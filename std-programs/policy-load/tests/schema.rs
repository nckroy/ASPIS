// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Schema fragments: what is kept of them, each limit at its edge and one
//! past it, and strict validation.

mod common;

use std::collections::BTreeMap;

use aspis_policy::shipped::SHIPPED;
use aspis_policy_load::{
    Kind, Policies, REASON, Refused, Schemas, TEXT,
    schema::{
        ACTION_NAME, ALL_FRAGMENT_WORDS, ALL_FRAGMENTS, ATTRIBUTE_NAME, AllOf, Attribute, CHECKS,
        CONTEXT_PARTS, FRAGMENT_LEVELS, FRAGMENT_WORDS, FRAGMENTS, Fault, Invalid, MEMBERSHIPS,
        NoSchema, Scan, TYPE_NAME, Type, scan,
    },
};
use cedar_policy::{ValidationMode, Validator};
use common::{LOOK, READ, SCHEMAS, SHAKE, committed, fixtures, joined_by_cedar, realm};

/// The least that a realm has.
const LEAST: &str = "namespace aspis {
    type Context = { a: String };
    entity principal in [aspis::group];
    entity group;
}";

fn join(texts: &[&str]) -> Result<Schemas, NoSchema> {
    Schemas::join([LEAST].into_iter().chain(texts.iter().copied()))
}

/// What is wrong with a fragment beside the least.
#[track_caller]
fn fault(text: &str) -> Fault {
    match join(&[text]) {
        Err(NoSchema::Fragment(1, fault)) => fault,
        Err(other) => panic!("{text}: {other}"),
        Ok(_) => panic!("{text}: taken"),
    }
}

#[test]
fn an_action_has_its_scopes_and_a_type_its_actions() {
    let scopes = |name: &str| -> Vec<String> {
        let action = SCHEMAS.action(name).unwrap();
        action.scopes.iter().map(|s| s.to_string()).collect()
    };
    assert_eq!(scopes(LOOK), [LOOK, READ]);
    assert_eq!(scopes(SHAKE), [SHAKE]);
    assert_eq!(scopes(READ), [READ]);
    // A method in two groups.
    let last = "org.example.binder/1/last";
    let mut of_last = scopes(last);
    assert_eq!(of_last.remove(0), last);
    of_last.sort();
    let groups = ["@notes", "@sessions"].map(|g| format!("org.example.binder/1/{g}"));
    assert_eq!(of_last, groups);
    assert!(SCHEMAS.action("org.example.shelf/1/peek").is_none());

    let actions = |name: &str| -> Vec<String> {
        let of = SCHEMAS.object_type(name).unwrap();
        of.actions.iter().map(|a| a.to_string()).collect()
    };
    let pdp = ["evaluate", "evaluations", "search_action", "search_subject"];
    let mut want = vec!["aspis.catalog/1/discover".to_string()];
    want.extend(pdp.map(|m| format!("aspis.pdp/1/{m}")));
    assert_eq!(actions("aspis.pdp"), want);
    assert_eq!(actions("org.example.box.item"), [LOOK, SHAKE]);
    assert!(actions("org.example.shelf").is_empty());
    assert!(SCHEMAS.object_type("org.example.barrel").is_none());
    assert!(SCHEMAS.object_type("org::example::box").is_none());

    let id = SCHEMAS.entity("org.example.box", "a").unwrap();
    assert_eq!(id.to_string(), r#"org::example::box::"a""#);
    assert!(SCHEMAS.entity("org.example.barrel", "a").is_none());
}

/// Every row of ADR 0085, rule 3, as the IDL compiler wrote it.
#[test]
fn a_type_has_its_attributes() {
    let of = &SCHEMAS.object_type("org.example.box").unwrap().attributes;
    let kind = |name: &str| of[name].kind.clone();
    for (name, want) in [
        ("open", Type::Bool),
        ("tier", Type::Long),
        ("weight", Type::Long),
        ("balance", Type::Long),
        ("size", Type::Long),
        ("title", Type::String),
        ("serial", Type::String),
        ("maker", Type::String),
        ("owner", Type::Entity("aspis.principal".into())),
        ("labels", Type::Set(Type::String.into())),
        (
            "teams",
            Type::Set(Type::Entity("aspis.group".into()).into()),
        ),
    ] {
        assert_eq!(kind(name), want, "{name}");
    }
    let names = |all: &[(u64, &str)]| -> std::sync::Arc<BTreeMap<u64, String>> {
        let all = all.iter().map(|(n, name)| (*n, name.to_string()));
        all.collect::<BTreeMap<_, _>>().into()
    };
    assert_eq!(
        kind("color"),
        Type::Enum(names(&[(1, "red"), (2, "green")]))
    );
    let marks = names(&[(1, "fragile"), (2, "heavy")]);
    assert_eq!(kind("marks"), Type::Flags(marks));
    let field = |kind, required| Attribute { kind, required };
    let place = [
        ("row".to_string(), field(Type::Long, true)),
        ("note".into(), field(Type::String, false)),
    ];
    assert_eq!(kind("place"), Type::Record(place.into()));
    let stamps = [
        ("by".to_string(), field(Type::String, true)),
        ("at".into(), field(Type::Long, true)),
    ];
    assert_eq!(
        kind("stamps"),
        Type::Set(Type::Record(stamps.into()).into())
    );
    let optional: Vec<_> = of.iter().filter(|(_, a)| !a.required).collect();
    assert_eq!(optional.len(), 1);
    assert_eq!(optional[0].0, "teams");
    // Its item's owner is optional, and a type without attributes has none.
    assert!(
        !SCHEMAS
            .object_type("org.example.box.item")
            .unwrap()
            .attributes["owner"]
            .required
    );
    assert!(
        SCHEMAS
            .object_type("aspis.pdp")
            .unwrap()
            .attributes
            .is_empty()
    );
}

/// An annotation holds for what is inside a sequence, and for a field.
#[test]
fn names_of_values_stand_where_the_attribute_does() {
    let of = |attribute: &str| {
        let text = format!("namespace a {{ entity b = {{ {attribute} }}; }}");
        let joined = join(&[&text]).map_err(|e| e.to_string())?;
        let attributes = &joined.object_type("a.b").unwrap().attributes;
        Ok::<_, String>(attributes["c"].kind.clone())
    };
    let values = |pairs: &[(u64, &str)]| {
        let all = pairs.iter().map(|(n, name)| (*n, name.to_string()));
        std::sync::Arc::new(all.collect::<BTreeMap<_, _>>())
    };
    let one = values(&[(1, "x")]);
    let set = |kind: Type| Type::Set(kind.into());
    for (attribute, want) in [
        (r#"@values("1=x") c: String"#, Type::Enum(one.clone())),
        (
            r#"@values("1=x") c: Set<String>"#,
            set(Type::Enum(one.clone())),
        ),
        (r#"@flags("1=x") c: Set<String>"#, Type::Flags(one.clone())),
        (
            r#"@flags("1=x") c: Set<Set<String>>"#,
            set(Type::Flags(one.clone())),
        ),
        // A type without a value, and one with the last number.
        (r#"@values("") c: String"#, Type::Enum(values(&[]))),
        ("@values c: String", Type::Enum(values(&[]))),
        (
            r#"@values("18446744073709551615=x") c: String"#,
            Type::Enum(values(&[(u64::MAX, "x")])),
        ),
    ] {
        assert_eq!(of(attribute), Ok(want), "{attribute}");
    }
    let field = of(r#"c: { @values("1=x") d: String, e: Set<String> }"#).unwrap();
    let Type::Record(fields) = field else {
        panic!("{field:?}")
    };
    assert_eq!(fields["d"].kind, Type::Enum(one));
    assert_eq!(fields["e"].kind, set(Type::String));
}

#[test]
fn only_what_the_idl_compiler_writes_is_taken() {
    let of = |attribute: &str| format!("namespace a {{ entity b = {{ {attribute} }}; }}");
    for attribute in [
        // Names of values for something else, twice, or that can't be read.
        r#"@values("1=x") c: Long"#,
        r#"@flags("1=x") c: String"#,
        r#"@flags("1=x") c: Bool"#,
        r#"@values("1=x") c: { d: String }"#,
        r#"@values("1=x") @flags("1=x") c: Set<String>"#,
        r#"@values("x") c: String"#,
        r#"@values("1=x,1=y") c: String"#,
        r#"@values("1=") c: String"#,
        r#"@values("-1=x") c: String"#,
        r#"@values("18446744073709551616=x") c: String"#,
        // Types that ASPIS has no row for, and a name that could be another.
        "c: b",
        "c: Set<b>",
        "c: { d: b }",
    ] {
        assert_eq!(fault(&of(attribute)), Fault::Form, "{attribute}");
    }
    for text in [
        "namespace a { entity b tags String; }",
        r#"namespace a { entity b enum ["x"]; }"#,
        "namespace a { type t = String; entity b = { c: t }; }",
        "namespace a { type t = String; entity b = { c: a::t }; }",
        "namespace a { type Context = { a: String }; }",
        // The context's type is no attribute's, and an action has no other.
        "namespace a { entity b = { c: aspis::Context }; }",
        r#"namespace aspis { action "a" appliesTo { principal: [aspis::principal], resource: [aspis::group] }; }"#,
        r#"namespace aspis { action "a" appliesTo { principal: [aspis::principal], resource: [aspis::group], context: {} }; }"#,
        // Names without their namespace, and a group of another one.
        "namespace a { entity b; entity c in [b]; }",
        r#"namespace aspis { action "a" appliesTo { principal: [principal], resource: [aspis::group], context: aspis::Context }; }"#,
        r#"namespace aspis { action "a" in [aspis::Action::"b"]; action "b"; }"#,
    ] {
        assert_eq!(fault(text), Fault::Form, "{text}");
    }
    // Cedar's own complaint about the text.
    assert!(matches!(fault("namespace a { entity }"), Fault::Unreadable(why) if !why.is_empty()));
    assert!(matches!(fault(&of("c: ipaddr(")), Fault::Bracket));
}

#[test]
fn what_no_fragment_can_make_good() {
    let nothing = Schemas::join([]).err();
    assert_eq!(nothing, Some(NoSchema::Lacks("aspis.principal")));
    let half = Schemas::join(["namespace aspis { entity principal; }"]).err();
    assert_eq!(half, Some(NoSchema::Lacks("aspis.group")));
    for texts in [
        // Two declare one type, and one names a type that nobody declares.
        &["namespace a { entity b; }", "namespace a { entity b; }"][..],
        &["namespace a { entity b = { c: x::y }; }"],
        &["namespace a { entity b in [x::y]; }"],
        &[r#"namespace aspis { action "a" in ["b"]; }"#],
        // Groups in a circle.
        &[r#"namespace aspis { action "a" in ["b"]; action "b" in ["a"]; }"#],
        // An action of another namespace could have the name of one of these.
        &[r#"namespace a { action "x"; }"#],
        &[r#"action "x";"#],
    ] {
        let why = join(texts).err();
        assert!(
            matches!(why, Some(NoSchema::Unjoined(_))),
            "{texts:?}: {why:?}"
        );
    }
}

/// The order of the tree is that of hashes, so none may count.
#[test]
fn the_order_of_fragments_means_nothing() {
    let texts = [committed(), fixtures()].concat();
    let backward = Schemas::join(texts.iter().rev().map(|t| &**t)).unwrap();
    let all = |of: &Schemas| -> Vec<String> {
        let types = of
            .object_types()
            .map(|(name, of)| format!("{name}: {of:?}"));
        let actions = of.actions().map(|(name, action)| {
            let mut scopes: Vec<_> = action.scopes.iter().collect();
            scopes[1..].sort();
            format!("{name}: {scopes:?}")
        });
        types.chain(actions).collect()
    };
    assert_eq!(all(&backward), all(&SCHEMAS));
}

#[test]
fn what_a_text_is_counted_as() {
    let of = |words, levels| Ok(Scan { words, levels });
    for (text, want) in [
        ("", of(0, 0)),
        ("a_1 b", of(2, 0)),
        ("a::b;", of(5, 0)),
        // A comment is nothing, to the end of its line.
        ("a // { [ \" \\\nb", of(2, 0)),
        ("a // {\rb", of(2, 0)),
        ("a / b", of(3, 0)),
        // A string is one, whatever name is in it.
        (r#""aspis.pdp/1/@decide""#, of(1, 0)),
        (r#""" "" ""#, Err(Fault::OddString)),
        ("Set<{a:b}>", of(8, 2)),
        ("{[(<>)]}{}", of(10, 4)),
        ("é", of(2, 0)),
        // What could hide a bracket, or show one that isn't there.
        (r#""a\"b""#, Err(Fault::OddString)),
        (r#""{""#, Err(Fault::OddString)),
        (r#"")""#, Err(Fault::OddString)),
        (r#""a//b""#, Err(Fault::OddString)),
        ("\"a\nb\"", Err(Fault::OddString)),
        ("\"a", Err(Fault::OddString)),
        ("}", Err(Fault::Bracket)),
        ("{]", Err(Fault::Bracket)),
        ("{(})", Err(Fault::Bracket)),
    ] {
        assert_eq!(scan(text), want, "{text}");
    }
    let deep = |n: usize| "<".repeat(n) + &">".repeat(n);
    assert_eq!(
        scan(&deep(FRAGMENT_LEVELS)),
        of(2 * FRAGMENT_LEVELS, FRAGMENT_LEVELS)
    );
    assert_eq!(scan(&deep(FRAGMENT_LEVELS + 1)), Err(Fault::TooDeep));
    // One that stays open is Cedar's to refuse.
    assert_eq!(scan("{ a"), of(2, 1));
}

/// The deepest that ADR 0085, rule 3 lets the IDL compiler write: 8 levels of
/// structs and sequences, with an enum in the innermost.
#[test]
fn eight_levels_in_an_attribute_fit() {
    let of = |pairs: usize| {
        let inner = r#"{ @values("1=x") a: String }"#.to_string();
        let nested = (1..pairs).fold(inner, |inner, _| format!("{{ a: Set<{inner}> }}"));
        format!("namespace a {{ entity b = {{ c: Set<{nested}> }}; }}")
    };
    assert_eq!(scan(&of(4)).map(|s| s.levels), Ok(FRAGMENT_LEVELS));
    assert!(join(&[&of(4)]).is_ok());
    assert_eq!(fault(&of(5)), Fault::TooDeep);
}

#[test]
fn each_limit_at_it_and_one_past() {
    // Octets of one.
    let long = |octets| {
        let text = "namespace a { entity b; } //";
        text.to_string() + &"x".repeat(octets - text.len())
    };
    assert!(join(&[&long(TEXT)]).is_ok());
    assert_eq!(fault(&long(TEXT + 1)), Fault::TooLong(TEXT + 1));

    // Octets of all.
    let whole = ALL_FRAGMENTS / TEXT - 1;
    let named = |n: usize, octets: usize| {
        let text = format!("namespace a {{ entity b{n}; }} //");
        text.clone() + &"x".repeat(octets - text.len())
    };
    let mut texts: Vec<_> = (0..whole).map(|n| named(n, TEXT)).collect();
    let rest = ALL_FRAGMENTS - whole * TEXT - LEAST.len();
    texts.push(named(whole, rest));
    let all = |texts: &[String]| {
        let texts: Vec<_> = texts.iter().map(|t| &**t).collect();
        join(&texts).err()
    };
    assert_eq!(all(&texts), None);
    texts[whole] = named(whole, rest + 1);
    assert_eq!(all(&texts), Some(NoSchema::Full(AllOf::Octets)));

    // Their number.
    let mut texts: Vec<_> = (2..=FRAGMENTS).map(|n| named(n, 40)).collect();
    assert_eq!(all(&texts), None);
    texts.push(named(1, 40));
    assert_eq!(all(&texts), Some(NoSchema::Full(AllOf::Fragments)));

    // Words of all: a type has 3, and a fragment 4 more.
    let words = |n: usize, words: usize| {
        let types = (words - 4) / 3;
        let more = ["", ";", ";;"][(words - 4) % 3];
        let types: String = (0..types).map(|m| format!("entity b{n}_{m};")).collect();
        let text = format!("namespace a {{{types}{more}}}");
        assert_eq!(scan(&text).unwrap().words, words);
        text
    };
    let one = |words: usize| Some(NoSchema::Fragment(1, Fault::TooManyWords(words)));
    assert_eq!(all(&[words(0, FRAGMENT_WORDS)]), None);
    assert_eq!(
        all(&[words(0, FRAGMENT_WORDS + 3)]),
        one(FRAGMENT_WORDS + 3)
    );
    let semicolon = words(0, FRAGMENT_WORDS) + ";";
    assert_eq!(all(&[semicolon]), one(FRAGMENT_WORDS + 1));
    let least = scan(LEAST).unwrap().words;
    let each = 1_000;
    let full = (ALL_FRAGMENT_WORDS - least) / each;
    let mut texts: Vec<_> = (0..full).map(|n| words(n, each)).collect();
    let rest = ALL_FRAGMENT_WORDS - least - full * each;
    // The last few may be words that Cedar refuses, after the count.
    texts.push(words(full, rest));
    let at_it = all(&texts);
    assert!(
        at_it.is_none() || matches!(at_it, Some(NoSchema::Fragment(_, Fault::Unreadable(_)))),
        "{at_it:?}"
    );
    texts[full] = words(full, rest + 1);
    assert_eq!(all(&texts), Some(NoSchema::Full(AllOf::Words)));

    // What types and actions are in. A principal is in a group.
    let chain = |n: usize| -> String {
        // The first is in nothing, the next in one, and so on.
        (1..n).fold("entity b0;".into(), |all, n| {
            format!("{all}entity b{n} in [a::b{}];", n - 1)
        })
    };
    let least = 1;
    let long = (0..)
        .find(|n| n * (n + 1) / 2 + least > MEMBERSHIPS)
        .unwrap();
    assert_eq!(long, 128);
    let rest = MEMBERSHIPS - least - long * (long - 1) / 2;
    let more =
        |n: usize| -> String { (0..n).map(|n| format!("entity c{n} in [a::b0];")).collect() };
    let of = |more: &str| vec![format!("namespace a {{ {}{more} }}", chain(long))];
    assert_eq!(all(&of(&more(rest))), None);
    let over = Some(NoSchema::Full(AllOf::Memberships));
    assert_eq!(all(&of(&more(rest + 1))), over);
    // Those of actions count with them.
    let actions = |n: usize| -> String {
        let of = (0..n).map(|n| format!("action \"{n}\" in [\"g\"];"));
        "action \"g\";".to_string() + &of.collect::<String>()
    };
    let both = |n: usize| {
        let actions = format!("namespace aspis {{ {} }}", actions(n));
        [of(&more(rest - 10)), vec![actions]].concat()
    };
    assert_eq!(all(&both(10)), None);
    assert_eq!(all(&both(11)), over);
    // A circle ends, and each in it is in all of them.
    let circle = |n: usize| {
        let types = (0..n).map(|m| format!("entity b{m} in [a::b{}];", (m + 1) % n));
        vec![format!("namespace a {{ {} }}", types.collect::<String>())]
    };
    assert_eq!(all(&circle(90)), None);
    assert_eq!(all(&circle(91)), over);

    // Checks: 2 for an object type that is in nothing, since a principal may
    // be in a group, and as many more for each type that it may be in.
    let above: String = (1..8)
        .map(|n| format!("entity d{n} in [a::d{}];", n - 1))
        .collect();
    let types: String = (0..16)
        .map(|n| format!("entity b{n} in [a::d6];"))
        .collect();
    let types = format!("namespace a {{ entity d0; {above}{types} }}");
    let every = (0..16).map(|n| format!("a::b{n}")).collect::<Vec<_>>();
    let checks = |last: &[&str]| {
        let applies = |n: usize, of: &str| {
            format!(
                "action \"{n}\" appliesTo {{ principal: [aspis::principal], resource: [{of}], context: aspis::Context }};"
            )
        };
        // 16 types with 16 checks each.
        let full = CHECKS / 256 - 1;
        let actions: String = (0..full).map(|n| applies(n, &every.join(","))).collect();
        let mut last = last.to_vec();
        last.extend(every[..15].iter().map(|kind| &**kind));
        let last = applies(full, &last.join(","));
        [
            types.clone(),
            format!("namespace aspis {{ {actions}{last} }}"),
        ]
    };
    assert_eq!(all(&checks(&["a::d7"])), None);
    let over = Some(NoSchema::Full(AllOf::Checks));
    assert_eq!(all(&checks(&["a::d7", "a::d0"])), over);
    // One more: a principal and an object that are in nothing.
    let one = "namespace aspis { action \"one\" appliesTo { principal: [a::d0], resource: [a::d0], context: aspis::Context }; }";
    let one_past = [checks(&["a::d7"]).to_vec(), vec![one.to_string()]].concat();
    assert_eq!(all(&one_past), over);

    // The context's type.
    let context = |fields: usize| {
        let fields: String = (0..fields).map(|n| format!("a{n}: Long,")).collect();
        let least = LEAST.replace("a: String", &fields);
        Schemas::join([&*least]).err()
    };
    assert_eq!(context(CONTEXT_PARTS - 1), None);
    let over = Some(NoSchema::Fragment(0, Fault::Form));
    assert_eq!(context(CONTEXT_PARTS), over);
}

/// The two policies that name `aspis.policy` have it from a stand-in.
#[test]
fn strict_validation_takes_every_policy_that_ships() {
    for shipped in SHIPPED {
        let text = shipped.text(&realm::group(1));
        assert_eq!(SCHEMAS.validate(Kind::Policy, &text), Ok(()), "{text}");
    }
}

/// Cedar's own validator finds the same, by all pairs.
#[test]
fn strict_validation_is_cedars() {
    let theirs = Validator::new(joined_by_cedar());
    let (mut good, mut bad) = (0, 0);
    let head = "permit (principal in ?principal, action in [%], resource == ?resource)";
    let read = head.replace('%', &format!("aspis::Action::\"{READ}\""));
    let discover = head.replace('%', "aspis::Action::\"aspis.catalog/1/discover\"");
    for (kind, text) in [
        (Kind::Template, format!("{read};")),
        (Kind::Template, format!("{discover};")),
        (Kind::Template, read.replace("== ?resource", "in ?resource") + ";"),
        (Kind::Template, format!("{read} when {{ context has token }};")),
        // An attribute that only some of the types have, or that is optional.
        (Kind::Template, format!("{read} when {{ resource.open }};")),
        (
            Kind::Template,
            format!("{read} when {{ resource is org::example::box && resource.open }};"),
        ),
        (
            Kind::Policy,
            r#"permit (principal, action, resource is org::example::box) when { principal in resource.teams };"#.into(),
        ),
        (
            Kind::Policy,
            r#"permit (principal, action, resource is org::example::box) when { resource has teams && principal in resource.teams };"#.into(),
        ),
        (
            Kind::Policy,
            r#"permit (principal, action, resource is org::example::box) when { resource.color == "red" };"#.into(),
        ),
        // Names that nobody declares, and types that don't fit.
        (Kind::Template, read.replace("@read", "@reed") + ";"),
        (Kind::Policy, "permit (principal in a::b::\"x\", action, resource);".into()),
        (Kind::Policy, "permit (principal, action, resource is org::example::crate);".into()),
        (Kind::Policy, "permit (principal, action, resource) when { principal.kind == 1 };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { principal.name == \"a\" };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { context.token.exp > 1 };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { 1 };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { [] == [] };".into()),
        // Mistakes in one that never holds.
        (Kind::Policy, "permit (principal, action, resource) when { principal == \"a\" };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { false } unless { 1 };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { (1 == \"a\") && false };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { principal.name == \"a\" && false };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { [1, \"a\"].contains(1) && false };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { !(true || principal.name == \"a\") };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { if principal.name == \"a\" then false else false };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { { a: principal.name }.a == 1 && false };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { principal in \"a\" };".into()),
        (Kind::Policy, "permit (principal, action, resource) when { principal == resource };".into()),
        // It never holds, which is a warning and no error.
        (Kind::Policy, "permit (principal, action, resource) when { false };".into()),
        (Kind::Policy, "permit (principal, action == aspis::Action::\"org.example.base/1/ping\", resource);".into()),
    ] {
        let mut set = Policies::new();
        set.load(kind, "p", &text).unwrap();
        let passed = theirs.validate(set.set(), ValidationMode::Strict).validation_passed();
        let ours = SCHEMAS.validate(kind, &text);
        assert_eq!(ours.is_ok(), passed, "{text}: {ours:?}");
        if let Err(why) = ours {
            let (Invalid::ByCedar(says) | Invalid::Unknown(says)) = &why else {
                panic!("{why:?}")
            };
            assert!(!says.is_empty());
            bad += 1;
        } else {
            good += 1;
        }
    }
    assert!(good >= 7 && bad >= 9, "{good} and {bad}");
}

#[test]
fn a_text_past_the_limits_is_never_validated() {
    let refused = |text: &str| SCHEMAS.validate(Kind::Policy, text);
    let long = "/".repeat(TEXT + 1);
    let too_long = Refused::TooLong(TEXT + 1);
    assert_eq!(refused(&long), Err(Invalid::Refused(too_long)));
    let why = refused("permit(");
    assert!(
        matches!(why, Err(Invalid::Refused(Refused::Unreadable(_)))),
        "{why:?}"
    );
    let template = "permit (principal in ?principal, action, resource);";
    assert!(refused(template).is_err());
}

/// Cedar would look for the name that is most like it, in a table of 8 octets
/// for each pair of letters. So it never gets one that nobody declares.
#[test]
fn a_long_name_is_refused_before_cedar_gets_it() {
    let at = |name: &str| format!("aspis::Action::\"{name}\"");
    let long = "x".repeat(20_000);
    let policy = |head: &str, when: &str| format!("permit ({head}) when {{ {when} }};");
    let open = "principal, action, resource";
    for text in [
        policy(
            &format!("principal, action == {}, resource", at(&long)),
            "true",
        ),
        policy(
            &format!("principal, action in [{}], resource", at(&long)),
            "true",
        ),
        policy(
            &format!("principal in a::{long}::\"x\", action, resource"),
            "true",
        ),
        policy(&format!("principal, action, resource is a::{long}"), "true"),
        policy(open, &format!("action == {}", at(&long))),
        policy(open, &format!("principal in a::{long}::\"x\"")),
        policy(open, &format!("resource is a::{long}")),
        policy(open, &format!("principal.{long}")),
        policy(open, &format!("principal has {long}")),
        policy(open, &format!("context has token.{long}")),
        policy(open, &format!("{{ {long}: 1 }}.y{long} == 1")),
        policy(open, &format!("{{ {long}: 1 }}.b == 1")),
    ] {
        let why = SCHEMAS.validate(Kind::Policy, &text);
        assert!(
            matches!(&why, Err(Invalid::Unknown(name)) if name.len() <= REASON),
            "{why:?}"
        );
    }
    // The last that is long enough for an attribute, and one past it.
    let has = |octets| policy(open, &format!("principal has {}", "x".repeat(octets)));
    let longest = SCHEMAS.validate(Kind::Policy, &has(ATTRIBUTE_NAME));
    assert_eq!(longest, Ok(()));
    let why = SCHEMAS.validate(Kind::Policy, &has(ATTRIBUTE_NAME + 1));
    assert!(matches!(why, Err(Invalid::Unknown(_))));

    // A fragment can't declare one either.
    assert_eq!(ATTRIBUTE_NAME, idl_rt::names::MAX_LABEL);
    assert_eq!(TYPE_NAME, idl_rt::names::MAX_NAME);
    assert_eq!(ACTION_NAME, idl_rt::names::MAX_ACTION_REF);
    let name = |octets| "x".repeat(octets);
    let attribute = |n| format!("namespace a {{ entity b = {{ {}: Long }}; }}", name(n));
    let kind = |n| format!("namespace a {{ entity {}; }}", name(n - 2));
    let action = |n| format!("namespace aspis {{ action \"{}\"; }}", name(n));
    for (of, most) in [
        (&attribute as &dyn Fn(usize) -> String, ATTRIBUTE_NAME),
        (&kind, TYPE_NAME),
        (&action, ACTION_NAME),
    ] {
        assert!(join(&[&of(most)]).is_ok());
        assert_eq!(fault(&of(most + 1)), Fault::Form);
    }
}

/// Whatever is cut out of a fragment, or changed in it, there is an answer.
#[test]
fn no_text_ends_the_process() {
    let texts = fixtures();
    let mut rng = realm::Rng(0xc32_5c4e);
    let signs = b"{}[]()<>\"\\/,;:?@=abc 1\n";
    let (mut taken, mut refused) = (0, 0);
    for _ in 0..1_000 {
        let text = &texts[rng.below(texts.len())];
        let mut octets = text.clone().into_bytes();
        for _ in 0..=rng.below(3) {
            let at = rng.below(octets.len());
            match rng.below(3) {
                0 => octets[at] = signs[rng.below(signs.len())],
                1 => octets.insert(at, signs[rng.below(signs.len())]),
                _ => drop(octets.drain(at..(at + rng.below(20)).min(octets.len()))),
            }
        }
        let text = String::from_utf8(octets).unwrap();
        match join(&[&text]) {
            Ok(_) => taken += 1,
            Err(why) => {
                assert!(!why.to_string().is_empty());
                refused += 1;
            }
        }
    }
    assert!(refused > 500, "{taken} taken, {refused} refused");
}
