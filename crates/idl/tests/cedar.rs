// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The Cedar back end (ADR 0085, rules 1 to 4): the fragments' exact text,
//! what the join refuses, what has no actions, the built-in part, and the
//! bound on a fragment. The fuzz workspace checks the same texts with
//! Cedar itself (rule 12).

mod common;

use idl::{
    Checked,
    cedar::{DISCOVER, Fragment, MAX_TEXT, Problem, base, file, schema},
};

/// Checks an interface of a dotted name, version 1.0 unless `header` says
/// otherwise.
fn interface(name: &str, header: &str, body: &str) -> Checked {
    let last = name.rsplit('.').next().unwrap();
    let version = if header.contains("version(") {
        ""
    } else {
        ", version(1.0)"
    };
    let src = format!(
        "edition 2026;\n[id({name}), object_id(reserved(1)){version}{header}]\ninterface {last} {{\n{body}\n}}\n"
    );
    common::check(src.as_bytes()).unwrap_or_else(|d| panic!("{src}\n{d:#?}"))
}

/// A file under the repository's roots.
fn repository(name: &str) -> Checked {
    common::check_file(&common::path_of(name, 1).unwrap())
}

fn refs(set: &[Checked]) -> Vec<&Checked> {
    set.iter().collect()
}

fn fragments(set: &[Checked]) -> Vec<Fragment> {
    schema(&refs(set)).unwrap_or_else(|p| panic!("{p:#?}"))
}

fn problems(set: &[Checked]) -> Vec<Problem> {
    let p = schema(&refs(set)).unwrap_err();
    // The built-in part is of the same set, so it is refused as well.
    if !p.iter().any(|p| p.message.contains("octets")) {
        assert_eq!(base(&refs(set)).unwrap_err(), p);
    }
    p
}

/// The one problem of a set: its interface, and a part of its message.
#[track_caller]
fn refused(set: &[Checked], interface: &str, message: &str) {
    let p = problems(set);
    assert_eq!(p.len(), 1, "{p:#?}");
    assert_eq!(format!("{}/{}", p[0].interface, p[0].major), interface);
    assert!(p[0].message.contains(message), "{}", p[0]);
    assert!(p[0].to_string().starts_with(interface), "{}", p[0]);
}

fn text_of<'f>(fragments: &'f [Fragment], name: &str) -> &'f str {
    let f = fragments.iter().find(|f| f.interface == name);
    &f.unwrap_or_else(|| panic!("no fragment of {name}")).text
}

const SHELF: &str = r#"namespace aspis {
  action "org.example.shelf/1/@read";
  action "org.example.shelf/1/look" in ["org.example.shelf/1/@read"] appliesTo {
    principal: [aspis::principal],
    resource: [org::example::box, org::example::box::item],
    context: aspis::Context
  };
  action "org.example.shelf/1/shake" appliesTo {
    principal: [aspis::principal],
    resource: [org::example::box, org::example::box::item],
    context: aspis::Context
  };
}
namespace org::example {
  entity box in [org::example::box, org::example::shelf] = {
    "open": Bool,
    "tier": Long,
    "weight": Long,
    "balance": Long,
    "size": Long,
    "title": String,
    "serial": String,
    "maker": String,
    "owner": aspis::principal,
    @values("1=red,2=green") "color": String,
    @flags("1=fragile,2=heavy") "marks": Set<String>,
    "labels": Set<String>,
    "place": { "row": Long, "note"?: String },
    "stamps": Set<{ "by": String, "at": Long }>,
    "teams"?: Set<aspis::group>
  };
  entity shelf in [org::example::box] = {
    "length": Long
  };
}
namespace org::example::box {
  entity item in [org::example::box] = {
    "owner"?: aspis::principal
  };
}
"#;

/// Every row of ADR 0085, rule 3's table, two types that are each other's
/// parents, and a type whose name begins with another's.
#[test]
fn the_shelfs_fragment() {
    let set = [
        repository("org.example.shelf"),
        repository("org.example.kinds"),
    ];
    let f = fragments(&set);
    assert_eq!(text_of(&f, "org.example.shelf"), SHELF);
    let shelf = f.iter().find(|f| f.interface == "org.example.shelf");
    let shelf = shelf.unwrap();
    assert_eq!((shelf.major, shelf.minor), (1, 0));
    // A file in the set gives its interface's actions another's types, and
    // its own type stands beside them.
    let kinds = text_of(&f, "org.example.kinds");
    assert!(
        kinds.contains(
            "  action \"org.example.kinds/1/put\" in [\"org.example.kinds/1/@write\"] appliesTo {\n    \
             principal: [aspis::principal],\n    resource: [org::example::box],\n"
        ),
        "{kinds}"
    );
    assert!(kinds.contains("  entity widget in [org::example::box] = {\n    \"owner\": String,\n"));
    // It is read at its newest minor: 1.1's attribute and 1.2's method.
    assert_eq!(f[0].minor, 2);
    assert!(kinds.contains("    \"labels\"?: Set<String>\n"));
    assert!(kinds.contains("action \"org.example.kinds/1/newest\""));
    // The retired method 7 has no name, and `*` is never an action.
    assert_eq!(kinds.matches("  action \"").count(), 3 + 9);
    assert!(!kinds.contains('*'));
    // A method is in every group it names.
    let two = interface(
        "org.example.two",
        ", groups(b, a)",
        "[group(b, a)] @1 m(); [group(a)] @2 n();",
    );
    assert_eq!(
        fragments(&[two])[0].text,
        "namespace aspis {\n  action \"org.example.two/1/@a\";\n  action \"org.example.two/1/@b\";\n  \
         action \"org.example.two/1/m\" in [\"org.example.two/1/@a\", \"org.example.two/1/@b\"];\n  \
         action \"org.example.two/1/n\" in [\"org.example.two/1/@a\"];\n}\n"
    );
}

/// Every type of the set and its own interface, whatever order they come
/// in, so the files are the same on every machine.
#[test]
fn the_order_of_the_set_changes_nothing() {
    let mut set = Vec::new();
    for name in [
        "aspis.pdp",
        "aspis.bind",
        "aspis.catalog",
        "aspis.manager",
        "aspis.kernel.fault",
        "aspis.kernel.cnode",
        "aspis.rpc",
        "org.example.shelf",
        "org.example.kinds",
        "org.example.base",
    ] {
        set.push(repository(name));
    }
    let want = (schema(&refs(&set)), base(&refs(&set)));
    let names: Vec<String> = want
        .0
        .iter()
        .flatten()
        .map(|f| f.interface.clone())
        .collect();
    assert_eq!(
        names,
        [
            "aspis.bind",
            "aspis.catalog",
            "aspis.manager",
            "aspis.pdp",
            "org.example.base",
            "org.example.kinds",
            "org.example.shelf"
        ]
    );
    let mut rng = common::Rng(31);
    for _ in 0..50 {
        for i in (1..set.len()).rev() {
            set.swap(i, rng.below(i + 1));
        }
        assert_eq!((schema(&refs(&set)), base(&refs(&set))), want);
    }
    // So are the problems of a set that doesn't join.
    let mut bad = vec![
        interface("org.example.a", "", "[type(aspis.x)] object x {}"),
        interface(
            "org.example.b",
            "",
            "[type(aspis.x), parents(a.b)] object x {}",
        ),
        interface(
            "org.example.c",
            "",
            "[type(c.d), implements(a.b/1)] object d {}",
        ),
    ];
    let want = problems(&bad);
    assert_eq!(want.len(), 5, "{want:#?}");
    bad.reverse();
    assert_eq!(problems(&bad), want);
}

/// A type's names are read in the file that declares it: an imported struct
/// holds an alias, an enum and a struct of its own file, and the importing
/// file has others of the same names (ADR 0085, rule 3).
#[test]
fn an_imported_type_is_read_in_its_own_file() {
    let lib = "edition 2026;
        [id(org.example.lib), object_id(reserved(2)), version(1.0)]
        interface lib {
            alias label = string<8>;
            enum shade: u8 { dark = 1 }
            struct inner { a: label, s: shade }
            alias inners = seq<inner, 4>;
            struct outer { i: inner, n: inners?, l: label }
        }";
    let src = "edition 2026;
        use org.example.lib/1.{outer, inners};
        [id(org.example.t), object_id(reserved(1)), version(1.0)]
        interface t {
            alias label = u32;
            flags shade: u8 { odd = 1 }
            struct inner { mine: bool }
            [type(org.example.o)]
            object o { p: outer, q: seq<outer, 2>?, r: inners, own: inner, l: label, s: shade }
        }";
    let c = idl::check(
        src.as_bytes(),
        &mut |r| (r.name == "org.example.lib").then(|| lib.as_bytes().to_vec()),
        &idl::Limits::default(),
    )
    .unwrap_or_else(|d| panic!("{d:#?}"));
    let inner = r#"{ "a": String, @values("1=dark") "s": String }"#;
    let outer = format!(r#"{{ "i": {inner}, "n"?: Set<{inner}>, "l": String }}"#);
    assert_eq!(
        fragments(&[c])[0].text,
        format!(
            "namespace org::example {{\n  entity o = {{\n    \"p\": {outer},\n    \"q\"?: Set<{outer}>,\n    \
             \"r\": Set<{inner}>,\n    \"own\": {{ \"mine\": Bool }},\n    \"l\": Long,\n    \
             @flags(\"1=odd\") \"s\": Set<String>\n  }};\n}}\n"
        )
    );
}

/// The annotations with the names of an enum's values and of flags (ADR 0085,
/// rule 3), which differ, since both `c` and `d` are sets of strings: wherever such a type stands, in the order of the file, at the
/// file's newest minor, and before no other attribute.
#[test]
fn the_names_of_values_stand_before_an_attribute() {
    let c = interface(
        "org.example.t",
        ", version(1.2)",
        "enum shade: u16 { [since(1.1)] late = 0x1ff, dark = 1, reserved 7, pale = 0 }
         flags mark: u64 { low = 1, reserved 4, top = 0x8000000000000000 }
         enum none: u8 {}
         flags no_bits: u8 { reserved 1 }
         [closed] enum shut: u8 { only = 3 }
         alias tint = shade;
         alias tints = seq<tint, 4>;
         struct inner { s: shade?, n: u8, deeper: deeper }
         struct deeper { m: seq<mark, 2> }
         [type(org.example.o)]
         object o {
             a: shade, b: tint?, c: tints, d: mark, e: none, f: no_bits, g: shut,
             h: inner, i: seq<inner, 2>, j: string<8>, k: seq<seq<tint, 2>, 2>
         }",
    );
    let shade = r#"@values("511=late,1=dark,0=pale") "#;
    let mark = r#"@flags("1=low,9223372036854775808=top") "#;
    let inner = format!(
        r#"{{ {shade}"s"?: String, "n": Long, "deeper": {{ {mark}"m": Set<Set<String>> }} }}"#
    );
    let want = [
        format!(r#"{shade}"a": String"#),
        format!(r#"{shade}"b"?: String"#),
        format!(r#"{shade}"c": Set<String>"#),
        format!(r#"{mark}"d": Set<String>"#),
        r#"@values("") "e": String"#.into(),
        r#"@flags("") "f": Set<String>"#.into(),
        r#"@values("3=only") "g": String"#.into(),
        format!(r#""h": {inner}"#),
        format!(r#""i": Set<{inner}>"#),
        r#""j": String"#.into(),
        format!(r#"{shade}"k": Set<Set<String>>"#),
    ];
    assert_eq!(
        fragments(&[c])[0].text,
        format!(
            "namespace org::example {{\n  entity o = {{\n    {}\n  }};\n}}\n",
            want.join(",\n    ")
        )
    );
}

/// The limit on a fragment counts the annotation: names alone pass it.
#[test]
fn the_limit_counts_the_names_of_values() {
    let set = |values: usize| {
        let long = "x".repeat(50);
        let values: String = (0..values)
            .map(|i| format!("v{i:04}{long} = {i}, "))
            .collect();
        [interface(
            "org.example.a",
            "",
            &format!("enum big: u16 {{ {values} }}\n[type(org.example.o)] object o {{ a: big }}"),
        )]
    };
    let f = fragments(&set(805));
    assert!((48_000..MAX_TEXT).contains(&f[0].text.len()));
    refused(&set(850), "org.example.a/1", "over 49152 octets");
}

/// What the join refuses, each naming the interface at fault.
#[test]
fn a_set_that_cant_join_is_refused() {
    let object = |attrs: &str| {
        let body = format!("[{attrs}] object thing {{}}");
        interface("org.example.a", "", &body)
    };
    // A type declared twice, in two files and in one.
    let thing = "type(org.example.thing)";
    let b = interface(
        "org.example.b",
        "",
        "[type(org.example.thing)] object thing {}",
    );
    refused(
        &[object(thing), b],
        "org.example.b/1",
        "type org.example.thing is declared twice: org.example.a/1 declares it too",
    );
    // The built-in types.
    for t in ["principal", "group"] {
        let c = interface("aspis.x", "", &format!("[type(aspis.{t})] object {t} {{}}"));
        refused(&[c], "aspis.x/1", &format!("type aspis.{t} is built in"));
    }
    // A type under aspis. from outside it, however deep, and a name that
    // only begins with the letters.
    for t in ["aspis.thing", "aspis.file.thing"] {
        refused(
            &[object(&format!("type({t})"))],
            "org.example.a/1",
            &format!("type {t} is under aspis."),
        );
    }
    fragments(&[object("type(aspis_x.thing)")]);
    // A parent, and the type of an ID, declared nowhere.
    refused(
        &[object(&format!("{thing}, parents(org.example.box)"))],
        "org.example.a/1",
        "type org.example.thing's parent org.example.box is declared nowhere",
    );
    let c = interface(
        "org.example.a",
        "",
        "[type(org.example.thing)] object thing { [entity(org.example.box)] of: seq<id, 2>? }",
    );
    refused(
        &[c],
        "org.example.a/1",
        "[entity(org.example.box)] on 'of' of type org.example.thing: org.example.box is declared nowhere",
    );
    // The built-in types are declared somewhere.
    fragments(&[object(&format!("{thing}, parents(aspis.group)"))]);
    // An interface that isn't in the set, at all or at that major.
    for i in ["org.example.c/1", "org.example.a/2"] {
        refused(
            &[object(&format!("{thing}, implements({i})"))],
            "org.example.a/1",
            &format!("type org.example.thing implements {i}, which isn't in the set"),
        );
    }
    // One with no actions: no methods, the kernel's own, or called by the
    // kernel.
    refused(
        &[object(&format!("{thing}, implements(org.example.a/1)"))],
        "org.example.a/1",
        "implements org.example.a/1, which has no actions",
    );
    for name in ["aspis.kernel.cnode", "aspis.kernel.fault"] {
        refused(
            &[
                repository(name),
                object(&format!("{thing}, implements({name}/1)")),
            ],
            "org.example.a/1",
            &format!("implements {name}/1, which has no actions"),
        );
    }
    // The same major twice, at any minors; two majors of one interface are
    // two interfaces.
    let at =
        |version: &str| interface("org.example.a", &format!(", version({version})"), "@1 m();");
    refused(
        &[at("1.0"), at("1.3")],
        "org.example.a/1",
        "the set has this major twice",
    );
    let two = fragments(&[at("2.0"), at("1.0")]);
    assert_eq!((two[0].major, two[1].major), (1, 2));
    assert!(two[1].text.contains("\"org.example.a/2/m\""));
}

/// Everything wrong with a set is reported at once.
#[test]
fn every_problem_is_reported() {
    let c = interface(
        "org.example.a",
        "",
        "[type(aspis.one), parents(x.y, x.z), implements(x.y/1)] object one { [entity(x.w)] a: id }
         [type(x.two), implements(x.y/2)] object two {}",
    );
    let p = problems(&[c]);
    assert_eq!(p.len(), 6, "{p:#?}");
}

/// Struct `s0` holds `leaf`, and each of `s1` to `s<n>` holds the one
/// before `width` times, so `s<n>` written in place is width^n copies of
/// `s0`.
fn growing(leaf: &str, width: usize, n: usize, attributes: usize) -> Checked {
    let mut body = format!("[closed] struct s0 {{ {leaf} }}\n");
    for i in 1..=n {
        let j = i - 1;
        let fields: String = (0..width).map(|k| format!("a{k}: s{j}, ")).collect();
        body += &format!("[closed] struct s{i} {{ {fields} }}\n");
    }
    let fields: String = (0..attributes).map(|i| format!("a{i}: s{n},")).collect();
    body += &format!("[type(org.example.big)] object big {{ {fields} }}\n@1 m();");
    interface("org.example.a", "", &body)
}

/// Structs of structs are written in place, so a small file can ask for a
/// text of any length. The checker bounds a type's octets on the wire, but
/// a closed struct with no fields takes none, so it allows 2^42 of them.
/// The writer stops at its limit, in time that grows with the limit and not
/// with the text.
#[test]
fn a_fragment_that_grows_without_end_stops() {
    let sets = [
        [growing("", 64, 7, 1)],
        // Millions of integers, which one message could still hold.
        [growing("a: u8", 9, 7, 1)],
        // Every attribute asks for it again.
        [growing("", 64, 7, 63)],
    ];
    let start = std::time::Instant::now();
    for set in &sets {
        refused(
            set,
            "org.example.a/1",
            "its Cedar schema fragment is over 49152 octets",
        );
    }
    // 2^42 records would take days, and this takes under a millisecond:
    // a slow host has a wide margin.
    let took = start.elapsed();
    assert!(took.as_secs() < 5, "{took:?}");
    // One that fits is written whole.
    let f = fragments(&[growing("a: u8", 32, 2, 1)]);
    assert_eq!(f[0].text.matches("{ \"a\": Long }").count(), 1 << 10);
    let f = fragments(&[growing("", 32, 2, 1)]);
    assert_eq!(f[0].text.matches("{}").count(), 1 << 10);
}

/// The limit is on octets, to the octet, and holds the file's comments too.
#[test]
fn the_limit_is_exact() {
    // Twelve objects of many long attributes come near the limit, and one
    // more object, grown by whole attributes, reaches it.
    let grown = |extra: usize| {
        let mut body = String::new();
        for o in 0..12 {
            let long = "x".repeat(50);
            let fields: String = (0..58).map(|i| format!("a{i:03}{long}: u8, ")).collect();
            body += &format!("[type(org.example.o{o})] object o{o} {{ {fields} }}\n");
        }
        body += "[type(org.example.b)] object b { a: u8, ";
        let (mut left, mut i) = (extra, 0);
        // `,\n    "<name>": Long` is a name and 14 octets. A name is at
        // least the 4 of `b000`, and at most 63.
        while left > 0 {
            let n = if left >= (14 + 45) + (14 + 4) {
                45
            } else {
                left - 14
            };
            body += &format!("b{i:03}{}: u8, ", "y".repeat(n - 4));
            left -= n + 14;
            i += 1;
        }
        interface("org.example.a", "", &(body + "}"))
    };
    let len = |c: &Checked| schema(&[c]).map(|f| f[0].text.len());
    let short = len(&grown(0)).unwrap();
    assert!(short + 60 < MAX_TEXT);
    let exact = grown(MAX_TEXT - short);
    assert_eq!(len(&exact).unwrap(), MAX_TEXT);
    refused(
        &[grown(MAX_TEXT - short + 1)],
        "org.example.a/1",
        "over 49152 octets",
    );
    // With its comments the longest text is over the limit, and a shorter
    // one isn't.
    // REUSE-IgnoreStart
    let spdx = ["SPDX-License-Identifier: MPL-2.0".to_string()];
    let f = schema(&[&exact]).unwrap();
    assert_eq!(file(&f[0], "v1.idl", &spdx), None);
    let f = schema(&[&grown(0)]).unwrap();
    let whole = file(&f[0], "v1.idl", &spdx).unwrap();
    assert!(whole.starts_with("// SPDX-License-Identifier: MPL-2.0\n//\n// org.example.a/1.0: "));
    // REUSE-IgnoreEnd
    assert!(whole.ends_with(&f[0].text));
    let head = &whole[..whole.len() - f[0].text.len()];
    assert!(head.lines().all(|l| l.is_empty() || l.starts_with("//")));
}

/// A `[kernel]` interface, one the kernel calls, and one of types alone
/// have no actions, and so no fragment unless they declare an object type.
#[test]
fn some_interfaces_have_no_fragment() {
    for name in [
        "aspis.kernel.cnode",
        "aspis.kernel.clock",
        "aspis.kernel.fault",
        "aspis.kernel.pager",
        "aspis.kernel.memory_request",
        "aspis.rpc",
        "aspis.boot.manifest",
    ] {
        assert_eq!(fragments(&[repository(name)]), [], "{name}");
    }
    let empty = interface("org.example.a", "", "struct s { a: f32 }");
    assert_eq!(fragments(&[empty]), []);
    assert_eq!(fragments(&[]), []);
    // An object type alone gives one, with no action in it.
    let types = interface("org.example.a", "", "[type(org.example.b)] object b {}");
    assert_eq!(
        fragments(&[types])[0].text,
        "namespace org::example {\n  entity b;\n}\n"
    );
    // An interface without actions may still declare a type.
    let called = interface(
        "aspis.kernel.fault",
        ", local",
        "[type(aspis.kernel.fault)] object fault {}\n@1 fault();",
    );
    assert_eq!(
        fragments(&[called])[0].text,
        "namespace aspis::kernel {\n  entity fault;\n}\n"
    );
    // A [local] interface has actions like any other. No type serves this
    // one, so its actions apply to nothing, and never to an empty list.
    let manager = fragments(&[repository("aspis.manager")]);
    let text = &manager[0].text;
    assert!(
        text.contains("  action \"aspis.manager/1/ready\";\n"),
        "{text}"
    );
    assert!(!text.contains("appliesTo") && !text.contains("[]"));
}

const BUILT_IN: &str = r#"  type Context = {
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
  entity principal in [aspis::group] = {
    "kind": String
  };
  entity group in [aspis::group];
"#;

/// Cedar refuses a text that opens a namespace twice, so the built-in part,
/// the PDP's own type and its actions share one.
#[test]
fn the_pdps_fragment_opens_aspis_once() {
    let set = [
        repository("aspis.pdp"),
        repository("aspis.catalog"),
        interface(
            "aspis.file",
            "",
            "[type(aspis.file), parents(aspis.directory), implements(aspis.file/1)] object file {}
             [type(aspis.directory)] object directory {}
             [type(aspis.file.version), parents(aspis.file)] object version {}
             @1 read();",
        ),
    ];
    let f = fragments(&set);
    let pdp = text_of(&f, "aspis.pdp");
    assert!(
        pdp.starts_with(&format!("namespace aspis {{\n{BUILT_IN}  entity pdp;\n")),
        "{pdp}"
    );
    for x in &f {
        let mut spaces: Vec<&str> = x
            .text
            .lines()
            .filter(|l| l.starts_with("namespace "))
            .collect();
        let n = spaces.len();
        spaces.sort();
        spaces.dedup();
        assert_eq!(spaces.len(), n, "{}", x.text);
        assert_eq!(x.text.contains("type Context"), x.interface == "aspis.pdp");
    }
    assert_eq!(
        text_of(&f, "aspis.file"),
        "namespace aspis {\n  entity file in [aspis::directory];\n  entity directory;\n  \
         action \"aspis.file/1/read\" appliesTo {\n    principal: [aspis::principal],\n    \
         resource: [aspis::file],\n    context: aspis::Context\n  };\n}\n\
         namespace aspis::file {\n  entity version in [aspis::file];\n}\n"
    );
}

/// The built-in part is `aspis.pdp/1`'s whatever that interface declares.
#[test]
fn a_bare_pdp_still_holds_the_built_in_part() {
    let bare = [interface("aspis.pdp", "", "struct s { a: u8 }")];
    let f = fragments(&bare);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].text, base(&refs(&bare)).unwrap());
    assert!(f[0].text.contains(BUILT_IN) && f[0].text.contains(DISCOVER));
}

/// `discover` applies to every object type, declared once in the set: by
/// `aspis.pdp/1`'s fragment, until `aspis.catalog/1` has the method.
#[test]
fn discover_is_declared_once() {
    let all = "action \"aspis.catalog/1/discover\"";
    let list = "appliesTo {\n    principal: [aspis::principal],\n    \
                resource: [aspis::pdp, org::example::thing],";
    let thing = || {
        interface(
            "org.example.a",
            "",
            "[type(org.example.thing)] object thing {}",
        )
    };
    let count =
        |f: &[Fragment]| -> usize { f.iter().map(|f| f.text.matches(DISCOVER).count()).sum() };

    // No catalog, and one that has a group of that name but no method.
    for more in [vec![], vec![repository("aspis.catalog")]] {
        let mut set = vec![repository("aspis.pdp"), thing()];
        set.extend(more);
        let f = fragments(&set);
        assert_eq!(count(&f), 1);
        let pdp = text_of(&f, "aspis.pdp");
        assert!(pdp.contains(&format!("  {all} {list}")), "{pdp}");
    }
    // A catalog that declares it, in a group: every type, though none
    // implements the catalog, and nothing in the PDP's fragment.
    let catalog = || {
        interface(
            "aspis.catalog",
            ", groups(find)",
            "[group(find)] @1 discover(); @2 other();",
        )
    };
    let f = fragments(&[repository("aspis.pdp"), thing(), catalog()]);
    assert_eq!(count(&f), 1);
    let text = text_of(&f, "aspis.catalog");
    assert!(
        text.contains(&format!("  {all} in [\"aspis.catalog/1/@find\"] {list}")),
        "{text}"
    );
    assert!(text.contains("  action \"aspis.catalog/1/other\";\n"));
    // Another major, or another interface, doesn't stand in for it.
    for (name, version) in [("aspis.catalog", "2.0"), ("aspis.other", "1.0")] {
        let c = interface(name, &format!(", version({version})"), "@1 discover();");
        let f = fragments(&[repository("aspis.pdp"), c]);
        assert_eq!(count(&f), 1);
        assert!(text_of(&f, "aspis.pdp").contains(all));
    }

    // A set without aspis.pdp/1 takes the same part alone.
    let set = [thing()];
    assert_eq!(
        base(&refs(&set)).unwrap(),
        format!(
            "namespace aspis {{\n{BUILT_IN}  {all} appliesTo {{\n    principal: [aspis::principal],\n    \
             resource: [org::example::thing],\n    context: aspis::Context\n  }};\n}}\n"
        )
    );
    let set = [thing(), catalog()];
    assert_eq!(
        base(&refs(&set)).unwrap(),
        format!("namespace aspis {{\n{BUILT_IN}}}\n")
    );
    // With no type at all, it applies to nothing.
    assert_eq!(
        base(&[]).unwrap(),
        format!("namespace aspis {{\n{BUILT_IN}  {all};\n}}\n")
    );
}

/// The committed fragments are what this crate writes, so what Cedar loads
/// in the fuzz workspace is what these tests describe.
#[test]
fn the_committed_fragments_are_current() {
    for root in common::roots() {
        let files: Vec<_> = common::idl_files()
            .into_iter()
            .filter(|p| p.starts_with(&root))
            .collect();
        let set: Vec<Checked> = files.iter().map(|p| common::check_file(p)).collect();
        let f = fragments(&set);
        assert!(f.len() >= 4);
        for (p, c) in files.iter().zip(&set) {
            let want = f.iter().find(|f| f.interface == c.unit().name);
            let have = std::fs::read_to_string(p.with_extension("cedarschema")).ok();
            let spdx = idl::generate::spdx_lines(&std::fs::read(p).unwrap());
            let want = want.map(|f| file(f, "v1.idl", &spdx).unwrap());
            assert_eq!(have, want, "{}: run cargo xtask idl --write", p.display());
        }
    }
}
