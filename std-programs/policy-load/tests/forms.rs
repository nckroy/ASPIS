// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The forms that the policy service refuses, each with a text that has it and
//! one that just hasn't, in each place where it could hide. Cedar's strict
//! validation takes every text here, so nobody else would have refused it.

mod common;

use std::sync::LazyLock;

use aspis_policy_load::{
    Kind, Refused, Schemas,
    forms::{Misuse, is_open},
};
use cedar_policy::{Context, Decision, Entities, Entity, EntityUid, Request, RestrictedExpression};
use common::{LOOK, SCHEMAS, committed, decide, fixtures, one};

/// A type with every sort of attribute that a form is about.
const PILE: &str = include_str!("data/pile.cedarschema");

static ALL: LazyLock<Schemas> = LazyLock::new(|| {
    let texts = [committed(), fixtures(), vec![PILE.into()]].concat();
    Schemas::join(texts.iter().map(|t| &**t)).unwrap()
});

/// What is wrong with a text, by its form alone.
#[track_caller]
fn misuse(kind: Kind, text: &str) -> Option<Misuse> {
    if let Err(e) = ALL.validate(kind, text) {
        panic!("{text}: Cedar itself refuses it: {e}");
    }
    ALL.misuse(kind, text).err()
}

/// The places where a condition can stand, or a part of one.
fn everywhere(condition: &str) -> Vec<(Kind, String)> {
    let policy = |rest: String| {
        let head = r#"(principal, action == aspis::Action::"org.example.pile/1/lift", resource)"#;
        (Kind::Policy, format!("forbid {head} {rest};"))
    };
    let c = condition;
    vec![
        policy(format!("when {{ {c} }}")),
        policy(format!("unless {{ {c} }}")),
        policy(format!("when {{ !({c}) }}")),
        policy(format!("when {{ resource.height > 3 }} unless {{ {c} }}")),
        policy(format!("when {{ resource.height > 3 && ({c}) }}")),
        policy(format!("when {{ ({c}) || resource.height > 3 }}")),
        policy(format!(
            "when {{ if {c} then true else resource.height > 3 }}"
        )),
        policy(format!(
            "when {{ if resource.height > 3 then ({c}) else false }}"
        )),
        policy(format!(
            "when {{ if resource.height > 3 then false else ({c}) }}"
        )),
        policy(format!("when {{ [{c}, false].contains(true) }}")),
        policy(format!("when {{ {{ a: {{ b: {c} }} }}.a.b }}")),
        policy(format!(
            "when {{ {{ a: 1, b: {c} }} == {{ a: 1, b: true }} }}"
        )),
        policy(format!("when {{ ({c}) == true }}")),
        (
            Kind::Template,
            format!(
                r#"permit (principal in ?principal,
                    action in [aspis::Action::"org.example.pile/1/lift"],
                    resource in ?resource) when {{ {c} }};"#
            ),
        ),
    ]
}

#[track_caller]
fn allowed(condition: &str) {
    for (kind, text) in everywhere(condition) {
        assert_eq!(misuse(kind, &text), None, "{text}");
    }
}

#[track_caller]
fn refused(condition: &str, want: &dyn Fn(&Misuse) -> bool) {
    for (kind, text) in everywhere(condition) {
        let found = misuse(kind, &text);
        assert!(found.as_ref().is_some_and(want), "{text}: {found:?}");
    }
}

/// Refusal 10. The PDP loads who asks, the object, and the principals and
/// groups that these name (ADR 0085, rule 13).
#[test]
fn in_is_for_what_a_decision_point_knows() {
    let group = r#"aspis::group::"g""#;
    let a_box = r#"org::example::box::"b""#;
    for left in [
        "principal",
        "resource.owner",
        "resource.part.maker",
        r#"resource["owner"]"#,
        "{ a: resource.owner }.a",
        "(if resource.height > 3 then principal else resource.owner)",
    ] {
        allowed(&format!("{left} in {group}"));
        allowed(&format!("{left} in [{group}, aspis::group::\"h\"]"));
        allowed(&format!("{left} is aspis::principal in {group}"));
    }
    allowed(&format!("resource in {a_box}"));
    allowed(&format!("resource is org::example::pile in {a_box}"));
    allowed(&format!("resource has team && resource.team in {group}"));
    allowed(&format!("context has node && context.node in {group}"));
    // The known side alone may be named: the other is only compared.
    allowed("resource in resource.next");
    allowed("resource in resource.piles");
    // To compare such an ID, and to ask for its type, is fine.
    allowed(&format!("resource.next == {a_box}"));
    allowed("resource.next is org::example::box");
    allowed(&format!("resource.piles.contains({a_box})"));

    let unknown = |start: &'static str| move |found: &Misuse| matches!(found, Misuse::UnknownAbove(what) if what.starts_with(start));
    for (left, start) in [
        ("resource.next", "resource"),
        (r#"resource["next"]"#, "resource"),
        ("resource.part.from", "resource"),
        ("{ a: resource.next }.a", "{"),
        ("{ a: { b: resource.next } }.a.b", "{"),
        (
            "(if resource.height > 3 then resource.next else resource.part.from)",
            "if",
        ),
        (
            r#"(if resource.height > 3 then org::example::box::"c" else resource.next)"#,
            "if",
        ),
        // One that a policy names itself, and nobody loads.
        (r#"org::example::box::"c""#, "org::example::box"),
    ] {
        refused(&format!("{left} in {a_box}"), &unknown(start));
        refused(&format!("{left} in [{a_box}]"), &unknown(start));
        refused(
            &format!("{left} is org::example::box in {a_box}"),
            &unknown(start),
        );
    }
    refused(
        &format!(r#"aspis::principal::"p" in {group}"#),
        &unknown("aspis::principal"),
    );
    // One that nobody knows is enough, whichever comes first.
    let named = r#"aspis::principal::"p""#;
    for (one, other) in [("principal", named), (named, "principal")] {
        let either = format!("(if resource.height > 3 then {one} else {other})");
        refused(&format!("{either} in {group}"), &unknown("if"));
        refused(&format!("{either} has kind"), &unknown("if"));
    }
    // The same for what it has, which Cedar takes for no, without an error.
    refused("resource.next has teams", &unknown("resource"));
    refused("resource.part.from has teams", &unknown("resource"));
    refused("resource has next.teams", &unknown("resource"));
    allowed("resource has team");
}

/// That is why: such a test is false, and no error says so.
#[test]
fn cedar_takes_what_it_does_not_know_for_no() {
    let uid = |kind: &str, id: &str| ALL.entity(kind, id).unwrap();
    let string = |s: &str| RestrictedExpression::new_string(s.into());
    let entity = RestrictedExpression::new_entity_uid;
    let nothing = || RestrictedExpression::new_set([]);
    let the_box = uid("org.example.box", "b");
    let part = RestrictedExpression::new_record([
        ("maker".into(), entity(uid("aspis.principal", "p"))),
        ("from".into(), entity(the_box.clone())),
        ("wood".into(), string("oak")),
    ])
    .unwrap();
    let attributes = [
        ("next", entity(the_box)),
        ("piles", nothing()),
        ("owner", entity(uid("aspis.principal", "p"))),
        ("name", string("n")),
        ("height", RestrictedExpression::new_long(1)),
        ("shade", string("red")),
        ("other", string("red")),
        ("shades", nothing()),
        ("marks", nothing()),
        ("part", part),
    ];
    let attributes = attributes.map(|(name, value)| (name.to_string(), value));
    let pile = uid("org.example.pile", "x");
    let object = Entity::new(pile.clone(), attributes.into(), [].into()).unwrap();
    let request = Request::new(
        uid("aspis.principal", "p"),
        action("org.example.pile/1/lift"),
        pile,
        Context::empty(),
        None,
    )
    .unwrap();
    let entities = loaded([object]);
    let ask = |condition: &str| {
        let policy = format!("permit (principal, action, resource) when {{ {condition} }};");
        decide(&request, one(&policy).set(), &entities)
    };
    let (yes, no) = ((Decision::Allow, 0), (Decision::Deny, 0));
    // The box is in the shelf, but nobody has said so here.
    assert_eq!(ask(r#"resource.next in org::example::shelf::"s""#), no);
    assert_eq!(ask("resource.next has teams"), no);
    // A name with a mistake in it.
    assert_eq!(ask(r#"resource.shade == "red""#), yes);
    assert_eq!(ask(r#"resource.shade == "rod""#), no);
}

#[expect(clippy::disallowed_methods, reason = "a few of the test's own")]
fn loaded<const N: usize>(entities: [Entity; N]) -> Entities {
    Entities::from_entities(entities, None).unwrap()
}

fn action(name: &str) -> EntityUid {
    #[expect(clippy::disallowed_methods, reason = "a name of the test's own")]
    format!("aspis::Action::\"{name}\"").parse().unwrap()
}

/// Refusal 11: the three forms, and names that are declared.
#[test]
fn a_name_of_a_value_is_one_that_a_fragment_declares() {
    let no_such = |attribute: &'static str, name: &'static str| {
        move |found: &Misuse| {
            *found
                == Misuse::NoSuchValue {
                    attribute: attribute.into(),
                    name: name.into(),
                }
        }
    };
    for (shade, attribute, good, bad) in [
        ("resource.shade", "shade", "red", "Red"),
        ("resource.part.wood", "wood", "pine", "red"),
        ("{ a: resource.shade }.a", "shade", "blue", "green"),
        // `"@7"` is a request's word for a value without a name.
        ("resource.shade", "shade", "blue", "@7"),
        ("resource.shade", "shade", "blue", ""),
    ] {
        allowed(&format!(r#"{shade} == "{good}""#));
        allowed(&format!(r#"{shade} != "{good}""#));
        allowed(&format!(r#""{good}" == {shade}"#));
        allowed(&format!(r#"["{good}"].contains({shade})"#));
        refused(&format!(r#"{shade} == "{bad}""#), &no_such(attribute, bad));
        refused(&format!(r#"{shade} != "{bad}""#), &no_such(attribute, bad));
        refused(&format!(r#""{bad}" == {shade}"#), &no_such(attribute, bad));
        refused(
            &format!(r#"["{good}", "{bad}"].contains({shade})"#),
            &no_such(attribute, bad),
        );
    }
    for (set, attribute, good, bad) in [
        ("resource.marks", "marks", "flat", "red"),
        ("resource.marks", "marks", "round", "@4"),
        ("resource.shades", "shades", "blue", "round"),
    ] {
        allowed(&format!(r#"{set}.contains("{good}")"#));
        refused(
            &format!(r#"{set}.contains("{bad}")"#),
            &no_such(attribute, bad),
        );
    }
    // A string that is no name of a value may be anything.
    allowed(r#"resource.name == "rod" && resource.name like "r*""#);
}

/// Every other use of such an attribute, where a wrong name would go unseen.
#[test]
fn a_value_is_used_in_no_other_way() {
    let form = |of: &'static str| move |found: &Misuse| *found == Misuse::ValueForm(of.into());
    for (condition, of) in [
        (r#"resource.shade like "r*""#, "shade"),
        ("resource.shade == resource.name", "shade"),
        ("resource.name == resource.shade", "shade"),
        ("resource.shade == resource.other", "shade"),
        (
            r#"["red", resource.name].contains(resource.shade)"#,
            "shade",
        ),
        (r#"[resource.shade].contains("rod")"#, "shade"),
        (
            r#"[resource.name, resource.shade].contains("rod")"#,
            "shade",
        ),
        (r#"{ a: resource.shade } == { a: "rod" }"#, "shade"),
        (r#"{ a: [resource.shade] }.a.contains("rod")"#, "shade"),
        (
            r#"(if resource.height > 3 then resource.shade else resource.other) == "rod""#,
            "shade",
        ),
        (
            r#"(if resource.height > 3 then resource.name else resource.other) == "rod""#,
            "other",
        ),
        (
            r#"resource.shade == (if resource.height > 3 then "rod" else "red")"#,
            "shade",
        ),
        (r#"resource.marks.containsAll(["rod"])"#, "marks"),
        (r#"resource.marks.containsAny(["rod"])"#, "marks"),
        (r#"["rod"].containsAll(resource.marks)"#, "marks"),
        ("resource.marks.isEmpty()", "marks"),
        (r#"resource.marks == ["rod"]"#, "marks"),
        ("resource.marks.contains(resource.name)", "marks"),
        ("resource.marks.contains(resource.shade)", "marks"),
        (r#"[resource.marks].contains(["rod"])"#, "marks"),
        (r#"resource.shades.containsAny(["rod"])"#, "shades"),
        (
            r#"resource.part == { maker: principal, from: resource.next, wood: "rod" }"#,
            "wood",
        ),
        (
            r#"[resource.part].contains({ maker: principal, from: resource.next, wood: "rod" })"#,
            "wood",
        ),
    ] {
        refused(condition, &form(of));
    }
}

/// Cedar's validator takes a question for a tag of a type that has none, and
/// no fragment has one. The answer is always no.
#[test]
fn a_tag_is_refused() {
    for (kind, text) in everywhere(r#"resource.hasTag("a")"#) {
        let found = misuse(kind, &text);
        assert!(
            matches!(found, Some(Misuse::UnknownForm(_))),
            "{text}: {found:?}"
        );
    }
    // Also where nothing leads to for any type of object.
    let hidden = r#"resource.height > 3 && (false && resource.hasTag("a"))"#;
    for (kind, text) in everywhere(hidden) {
        let found = misuse(kind, &text);
        assert!(
            matches!(found, Some(Misuse::UnknownForm(_))),
            "{text}: {found:?}"
        );
    }
}

/// What an attribute is depends on the type of the object. A part that Cedar
/// never reaches for a type isn't judged for it, and one that it reaches for
/// any type is.
#[test]
fn each_type_of_object_is_looked_at() {
    let policy = |head: &str, condition: &str| {
        let action = r#"action == aspis::Action::"org.example.pile/1/drop""#;
        let text = format!("forbid (principal, {action}, {head}) when {{ {condition} }};");
        misuse(Kind::Policy, &text)
    };
    // A heap's shade is any string, and its `next` a principal.
    let rod = r#"resource.shade == "rod""#;
    let above = r#"resource.next in aspis::group::"g""#;
    let heap = "resource is org::example::heap";
    let pile = "resource is org::example::pile";
    assert_eq!(policy(heap, rod), None);
    assert_eq!(policy(heap, above), None);
    assert!(policy(pile, rod).is_some());
    assert!(policy("resource", rod).is_some());
    assert!(policy(r#"resource == org::example::pile::"p""#, rod).is_some());
    assert_eq!(policy(r#"resource == org::example::heap::"p""#, rod), None);
    assert!(
        policy(
            r#"resource is org::example::pile in org::example::box::"b""#,
            rod
        )
        .is_some()
    );

    assert_eq!(policy("resource", &format!("{heap} && {rod}")), None);
    assert_eq!(policy("resource", &format!("!({pile}) && {rod}")), None);
    assert_eq!(policy("resource", &format!("{pile} || {rod}")), None);
    assert_eq!(
        policy("resource", &format!("if {pile} then true else {rod}")),
        None
    );
    assert!(policy("resource", &format!("{pile} && {rod}")).is_some());
    assert!(policy("resource", &format!("{heap} || {rod}")).is_some());
    assert!(policy("resource", &format!("if {heap} then true else {rod}")).is_some());
    // In the other order Cedar looks at the shade first.
    assert!(policy("resource", &format!("{rod} && {heap}")).is_some());
}

#[track_caller]
fn forgotten(kind: Kind, text: &str) -> Vec<String> {
    // It is sound: what is found here is taken.
    assert_eq!(misuse(kind, text), None, "{text}");
    let found = ALL.forgets_the_revoked(kind, text).unwrap();
    found.into_iter().collect()
}

/// **A rule about the groups or the kind of whom an attribute names changes on
/// the day that one is removed** (ADR 0085, rule 13). It is found wherever it
/// stands, and isn't if it asks for the kind `revoked` too.
#[test]
fn a_rule_that_forgets_the_revoked_is_found() {
    let group = r#"aspis::group::"g""#;
    let owner = &["owner"][..];
    for (condition, want) in [
        (format!("resource.owner in {group}"), owner),
        (format!("resource.owner in [{group}]"), owner),
        (
            format!("resource.owner is aspis::principal in {group}"),
            owner,
        ),
        (format!(r#"resource["owner"] in {group}"#), owner),
        (format!("{{ a: resource.owner }}.a in {group}"), owner),
        (r#"resource.owner.kind == "external""#.into(), owner),
        (r#"resource.owner.kind != "external""#.into(), owner),
        (
            r#"["person", "node"].contains(resource.owner.kind)"#.into(),
            owner,
        ),
        (r#"resource.owner.kind like "p*""#.into(), owner),
        ("resource.owner.kind == principal.kind".into(), owner),
        // The word is the one that a decision point gives, and no other.
        (r#"resource.owner.kind == "revokd""#.into(), owner),
        // Somebody else's kind, and a word that is no kind.
        (
            format!(r#"resource.owner in {group} || principal.kind == "revoked""#),
            owner,
        ),
        (
            format!(r#"resource.owner in {group} || resource.name == "revoked""#),
            owner,
        ),
        // Each attribute by itself, in a struct too.
        (format!("resource.part.maker in {group}"), &["part.maker"]),
        (
            format!(
                "resource.owner in {group} || \
                 (resource.part.maker in {group} && resource.part.maker.kind != \"revoked\")"
            ),
            owner,
        ),
        (
            format!(
                "(if resource.height > 3 then resource.owner else resource.part.maker) in {group}"
            ),
            &["owner", "part.maker"],
        ),
        // Whoever asks for it knows.
        (
            format!(r#"resource.owner in {group} || resource.owner.kind == "revoked""#),
            &[],
        ),
        (
            format!(r#""revoked" != resource.owner.kind && !(resource.owner in {group})"#),
            &[],
        ),
        (
            r#"["external", "revoked"].contains(resource.owner.kind)"#.into(),
            &[],
        ),
        (r#"resource.owner.kind == "revoked""#.into(), &[]),
        // Who it is stays known, and what the others are doesn't change.
        ("resource.owner == principal".into(), &[]),
        ("resource.owner is aspis::principal".into(), &[]),
        (format!("principal in {group}"), &[]),
        (r#"principal.kind == "external""#.into(), &[]),
        (format!("context has node && context.node in {group}"), &[]),
        (
            r#"context has node && context.node.kind == "node""#.into(),
            &[],
        ),
        (
            format!("resource has team && resource.team in {group}"),
            &[],
        ),
        ("resource in resource.next".into(), &[]),
        ("resource.height > 3".into(), &[]),
    ] {
        for (kind, text) in everywhere(&condition) {
            assert_eq!(forgotten(kind, &text), want, "{text}");
        }
    }

    // For each type that the policy is about, by itself: a heap has an
    // attribute `next` that names a principal, and a pile one that names a box.
    let policy = |condition: &str| {
        let head = r#"(principal, action == aspis::Action::"org.example.pile/1/drop", resource)"#;
        forgotten(
            Kind::Policy,
            &format!("forbid {head} when {{ {condition} }};"),
        )
    };
    let heap = "resource is org::example::heap";
    let next = format!("resource.next in {group}");
    assert_eq!(policy(&format!("{heap} && {next}")), ["next"]);
    assert_eq!(
        policy(&format!(
            "if {heap} then {next} else resource.owner.kind == \"revoked\""
        )),
        ["next"]
    );
    // The rule that ADR 0085, rule 13 recommends, for every type of object, and
    // the one that it warns of. The policy service's tests have its exact text.
    let all_types = |rest: &str| {
        let text = format!(
            "forbid (principal, action, resource) \
             unless {{ principal in {group} && resource is aspis::policy }} when {{ \
             resource has owner && (resource.owner in {group}{rest}) }};"
        );
        forgotten(Kind::Policy, &text)
    };
    assert_eq!(
        all_types(r#" || resource.owner.kind == "revoked""#),
        [""; 0]
    );
    assert_eq!(all_types(""), ["owner"]);
    // One without a condition, and one that nothing leads to.
    let all = "permit (principal, action, resource);";
    assert_eq!(forgotten(Kind::Policy, all), [""; 0]);
    let never = format!("{heap} && false && {next}");
    assert_eq!(policy(&never), [""; 0]);
}

/// **Two attributes with the same last name are two.** Whoever asks whether the
/// one's principal was revoked hasn't asked it of the other's.
#[test]
fn the_same_name_twice() {
    let pile = PILE.replace("\"maker\": aspis::principal", "\"owner\": aspis::principal");
    assert_ne!(pile, PILE);
    let texts = [committed(), fixtures(), vec![pile]].concat();
    let schemas = Schemas::join(texts.iter().map(|t| &**t)).unwrap();
    let group = r#"aspis::group::"g""#;
    let (own, parts) = ("resource.owner", "resource.part.owner");
    let is_in = |who: &str| format!("{who} in {group}");
    let revoked = |who: &str| format!("{who}.kind == \"revoked\"");
    let both = format!("(if resource.height > 3 then {own} else {parts})");
    for (condition, want) in [
        (is_in(own), &["owner"][..]),
        (is_in(parts), &["part.owner"]),
        (
            format!("{} || {}", is_in(own), is_in(parts)),
            &["owner", "part.owner"],
        ),
        (format!("{} || {}", is_in(own), revoked(parts)), &["owner"]),
        (
            format!("{} || {}", is_in(parts), revoked(own)),
            &["part.owner"],
        ),
        (
            format!("{} || {}", is_in(&both), revoked(own)),
            &["part.owner"],
        ),
        (format!("{} || {}", is_in(parts), revoked(parts)), &[]),
        (format!("{} || {}", is_in(own), revoked(&both)), &[]),
        // In a struct that the policy writes, it is still the same one.
        (
            format!("{{ a: {parts} }}.a in {group} || {}", revoked(parts)),
            &[],
        ),
    ] {
        for (kind, text) in everywhere(&condition) {
            schemas.validate(kind, &text).unwrap();
            let found = schemas.forgets_the_revoked(kind, &text).unwrap();
            assert_eq!(Vec::from_iter(found), want, "{text}");
        }
    }
}

/// A limit is a limit here too, and no text that Cedar reads runs out of the
/// levels that the walk may go.
#[test]
fn the_walk_has_an_end() {
    let long = "x".repeat(aspis_policy_load::TEXT + 1);
    assert_eq!(
        ALL.misuse(Kind::Policy, &long),
        Err(Misuse::Refused(Refused::TooLong(long.len())))
    );
    assert!(is_open(&long).is_err());
    assert!(ALL.could_stop_administrators(&long, "g").is_err());
    // The deepest text for each sort of bracket and each chain.
    let head = "forbid (principal, action, resource) when {";
    let mut taken = 0;
    for n in 1..=aspis_policy_load::DEPTH {
        let nots = format!("{head} {}true }};", "!".repeat(n));
        let brackets = format!("{head} {}true{} }};", "(".repeat(n), ")".repeat(n));
        let ands = format!("{head} true{} }};", " && true".repeat(n));
        let ors = format!("{head} false{} }};", " || false".repeat(n));
        let ifs = format!(
            "{head} {}true{} }};",
            "if true then ".repeat(n),
            " else false".repeat(n)
        );
        let lists = format!(
            "{head} {}true{} }};",
            "[".repeat(n),
            "].contains(true)".repeat(n)
        );
        let fields = format!("{head} {}true{} }};", "{a: ".repeat(n), "}.a".repeat(n));
        for text in [nots, brackets, ands, ors, ifs, lists, fields] {
            if ALL.validate(Kind::Policy, &text).is_ok() {
                assert_eq!(ALL.misuse(Kind::Policy, &text), Ok(()), "{text}");
                taken += 1;
            }
        }
    }
    assert!(taken > 60, "{taken}");
}

/// Refusal 3: a `permit` whose head names nobody and nothing.
#[test]
fn a_permit_for_the_whole_realm_is_seen() {
    let act = format!(r#"action == aspis::Action::"{LOOK}""#);
    for (text, open) in [
        ("permit (principal, action, resource);".to_string(), true),
        (format!("permit (principal, {act}, resource);"), true),
        (
            format!("permit (principal is aspis::principal, {act}, resource);"),
            true,
        ),
        (
            format!("permit (principal, {act}, resource is org::example::box);"),
            true,
        ),
        // What the conditions name doesn't count: they may hold for anybody.
        (
            format!(
                r#"permit (principal, {act}, resource) when {{ principal in aspis::group::"g" }};"#
            ),
            true,
        ),
        (
            format!(r#"permit (principal == aspis::principal::"p", {act}, resource);"#),
            false,
        ),
        (
            format!(r#"permit (principal in aspis::group::"g", {act}, resource);"#),
            false,
        ),
        (
            format!(
                r#"permit (principal is aspis::principal in aspis::group::"g", {act}, resource);"#
            ),
            false,
        ),
        (
            format!(r#"permit (principal, {act}, resource == org::example::box::"b");"#),
            false,
        ),
        (
            format!(r#"permit (principal, {act}, resource in org::example::box::"b");"#),
            false,
        ),
        ("forbid (principal, action, resource);".to_string(), false),
    ] {
        SCHEMAS.validate(Kind::Policy, &text).unwrap();
        assert_eq!(is_open(&text), Ok(open), "{text}");
    }
}

const ADMINISTRATORS: &str = "the-administrators";

fn could_stop(text: &str) -> bool {
    SCHEMAS
        .validate(Kind::Policy, text)
        .unwrap_or_else(|e| panic!("{text}: {e}"));
    SCHEMAS
        .could_stop_administrators(text, ADMINISTRATORS)
        .unwrap()
}

/// Refusal 6: what the head has to leave open.
#[test]
fn only_a_head_that_touches_the_service_counts() {
    let action = |name: &str| format!(r#"aspis::Action::"{name}""#);
    let discover = action("aspis.catalog/1/discover");
    let put = action("aspis.policy/1/put_policy");
    let administer = action("aspis.policy/1/@administer");
    let pass_on = action("aspis.policy/1/pass_on");
    let (look, decide) = (action(LOOK), action("aspis.pdp/1/@decide"));
    for (head, touches) in [
        ("action".into(), true),
        (format!("action == {discover}"), true),
        (format!("action == {put}"), true),
        (format!("action in {administer}"), true),
        (format!("action in [{look}, {put}]"), true),
        (format!("action in [{discover}]"), true),
        // Not one of the group, but of the interface.
        (format!("action == {pass_on}"), true),
        (format!("action == {look}"), false),
        (format!("action in [{look}, {decide}]"), false),
    ] {
        let text = format!("forbid (principal, {head}, resource);");
        assert_eq!(could_stop(&text), touches, "{text}");
    }
    for (head, touches) in [
        ("resource", true),
        ("resource is aspis::policy", true),
        (r#"resource == aspis::policy::"p""#, true),
        (r#"resource in aspis::policy::"p""#, true),
        (r#"resource is aspis::policy in aspis::policy::"p""#, true),
        ("resource is aspis::pdp", false),
        (r#"resource == aspis::directory::"d""#, false),
        // The service is in nothing, so no rule on a directory reaches it.
        (r#"resource in aspis::directory::"d""#, false),
        (
            r#"resource is aspis::directory in aspis::directory::"d""#,
            false,
        ),
    ] {
        let text = format!("forbid (principal, action, {head});");
        assert_eq!(could_stop(&text), touches, "{text}");
    }
    // Whom it names doesn't matter: anybody may become an administrator.
    assert!(could_stop(
        r#"forbid (principal == aspis::principal::"p", action, resource);"#
    ));
}

/// Refusal 6: the two forms that can't stop anybody there.
#[test]
fn the_first_condition_lets_administrators_through() {
    let way = SCHEMAS.way_through(ADMINISTRATORS).unwrap();
    assert_eq!(
        way,
        r#"unless { principal in aspis::group::"the-administrators" && resource is aspis::policy }"#
    );
    let forbid = "forbid (principal, action, resource)";
    let permit = "permit (principal, action, resource)";
    let overflow = "when { context has token && context.token.exp + 9223372036854775807 > 0 }";
    for (text, stops) in [
        (format!("{permit};"), false),
        (format!("{forbid};"), true),
        (format!("{forbid} {way};"), false),
        (format!("{forbid} {way} {overflow};"), false),
        (format!("{permit} {way} {overflow};"), false),
        // One that ends in an error denies, by whichever effect.
        (format!("{permit} {overflow};"), true),
        (format!("{permit} when {{ true }};"), true),
        (format!("{forbid} {overflow} {way};"), true),
        (format!("{forbid} when {{ true }} {way};"), true),
        // Inside another condition it isn't the first.
        (
            format!(
                "{forbid} when {{ !(principal in aspis::group::\"{ADMINISTRATORS}\" && resource \
                 is aspis::policy) || context.channel == \"remote\" }};"
            ),
            true,
        ),
        // The same as a `when`, which Cedar reads as the same.
        (
            format!(
                "{forbid} when {{ !(principal in aspis::group::\"{ADMINISTRATORS}\" && resource \
                 is aspis::policy) && context.channel == \"remote\" }};"
            ),
            false,
        ),
        // A `when` of the line stops nobody but them.
        (format!("{forbid} {};", way.replace("unless", "when")), true),
        (
            format!("{forbid} {};", way.replace(ADMINISTRATORS, "x")),
            true,
        ),
        (format!("{forbid} {};", way.replace("policy", "pdp")), true),
        (format!("{forbid} {};", way.replace("&&", "||")), true),
        (
            format!(
                "{forbid} {};",
                way.replace("principal in", "principal is aspis::principal in")
            ),
            true,
        ),
        (
            format!("{forbid} unless {{ principal in aspis::group::\"{ADMINISTRATORS}\" }};"),
            true,
        ),
        (
            format!("{forbid} {};", way.replace(" }", " && context has token }")),
            true,
        ),
    ] {
        assert_eq!(could_stop(&text), stops, "{text}");
    }
}

/// What that form promises, by Cedar's own answer: with the line, no rule and
/// no error reaches an administrator at the policy service.
#[test]
fn cedar_lets_administrators_through_behind_the_line() {
    let uid = |kind: &str, id: &str| SCHEMAS.entity(kind, id).unwrap();
    let group = uid("aspis.group", ADMINISTRATORS);
    let person = |id: &str, groups: &[EntityUid]| {
        Entity::new(
            uid("aspis.principal", id),
            [(
                "kind".to_string(),
                RestrictedExpression::new_string("person".into()),
            )]
            .into(),
            groups.iter().cloned().collect(),
        )
        .unwrap()
    };
    let service = uid("aspis.policy", "service");
    let entities = loaded([
        person("admin", std::slice::from_ref(&group)),
        person("other", &[]),
        Entity::new_no_attrs(service.clone(), [].into()),
    ]);
    let ask = |who: &str, rule: &str| {
        let mut set = one("permit (principal, action, resource);");
        set.load(Kind::Policy, "rule", rule).unwrap();
        let action = action("aspis.policy/1/put_policy");
        let who = uid("aspis.principal", who);
        let request = Request::new(who, action, service.clone(), Context::empty(), None).unwrap();
        decide(&request, set.set(), &entities)
    };
    let way = SCHEMAS.way_through(ADMINISTRATORS).unwrap();
    for (effect, condition) in [
        ("forbid", ""),
        ("forbid", "when { 9223372036854775807 + 1 > 0 }"),
        ("permit", "when { 9223372036854775807 + 1 > 0 }"),
        ("forbid", "unless { context.token.acr == \"high\" }"),
        ("forbid", "when { context.token.auth_time < 5 }"),
    ] {
        let head = format!("{effect} (principal, action, resource)");
        let with = format!("{head} {way} {condition};");
        assert_eq!(ask("admin", &with), (Decision::Allow, 0), "{with}");
        // Anybody else meets the rule, or its error.
        let met = |answer: (Decision, usize)| answer != (Decision::Allow, 0);
        assert!(met(ask("other", &with)), "{with}");
        assert!(met(ask("admin", &format!("{head} {condition};"))));
        // Behind another condition the line comes too late for an error.
        if condition.starts_with("when { 9") {
            let late = format!("{head} {condition} {way};");
            assert!(met(ask("admin", &late)), "{late}");
        }
    }
}

/// What ships is judged as anything else, and only the ceiling and the rule
/// on external principals could stop somebody. They may, since they are
/// protected. `nodes-certify` permits something to every node, and
/// `people-look`, `people-me` and `people-settings` to every person, so their
/// heads name nobody. No other name could have such a text.
#[test]
fn what_ships_has_good_forms() {
    use aspis_policy::shipped::{NODES_CERTIFY, PEOPLE_LOOK, PEOPLE_ME, PEOPLE_SETTINGS};
    let mut stop = Vec::new();
    for shipped in aspis_policy::shipped::SHIPPED {
        let administrators = common::realm::group(1);
        let text = shipped.text(&common::realm::names(administrators));
        SCHEMAS.validate(Kind::Policy, &text).unwrap();
        assert_eq!(SCHEMAS.misuse(Kind::Policy, &text), Ok(()), "{text}");
        let forgets = SCHEMAS.forgets_the_revoked(Kind::Policy, &text);
        assert!(forgets.unwrap().is_empty(), "{text}");
        let open = [NODES_CERTIFY, PEOPLE_LOOK, PEOPLE_ME, PEOPLE_SETTINGS].contains(&shipped);
        assert_eq!(is_open(&text), Ok(open), "{text}");
        let could = SCHEMAS.could_stop_administrators(&text, &administrators.to_string());
        if could.unwrap() {
            stop.push(shipped.name);
        }
    }
    stop.sort();
    assert_eq!(stop, ["external-principals", "token-ceiling"]);
}
