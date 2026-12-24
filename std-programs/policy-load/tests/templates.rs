// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Templates and the grants linked to them: the one form that is taken, half
//! of the limits, 128 links, and whether one template narrows another.

mod common;

use aspis_policy_load::{
    ALL_LISTED, ALL_PARTS, ALL_PATTERNS, ALL_TEXT, ALL_WORDS, Full, LISTED, POLICIES, Refused,
    Size, TEXT, Templates, WORDS, count,
    templates::{LINKS, Misfit, NoLink, NoTemplate, unlike},
};
use cedar_policy::EntityUid;
use common::{LOOK, READ, SCHEMAS, SHAKE};

const EQ: &str = "resource == ?resource";
const IN: &str = "resource in ?resource";

/// A template with this list of actions, this resource and these conditions.
fn grant(actions: &str, resource: &str, conditions: &str) -> String {
    format!("permit (principal in ?principal, {actions}, {resource}) {conditions};")
}

/// `action in [...]`.
fn among(names: &[&str]) -> String {
    let names: Vec<_> = names.iter().map(|n| action(n)).collect();
    format!("action in [{}]", names.join(", "))
}

fn action(name: &str) -> String {
    format!("aspis::Action::\"{name}\"")
}

fn person(id: &str) -> EntityUid {
    SCHEMAS.entity("aspis.principal", id).unwrap()
}

fn the_box(id: &str) -> EntityUid {
    SCHEMAS.entity("org.example.box", id).unwrap()
}

#[test]
fn only_one_form_is_a_grant() {
    let read = among(&[READ]);
    for (text, want) in [
        (grant(&read, EQ, ""), None),
        (grant(&read, IN, ""), None),
        (grant(&format!("action == {}", action(LOOK)), EQ, ""), None),
        (grant(&format!("action in {}", action(READ)), EQ, ""), None),
        (grant(&read, EQ, "when { context has token }"), None),
        (
            grant(&read, EQ, "").replace("permit", "forbid"),
            Some(Misfit::Effect),
        ),
        (grant("action", EQ, ""), Some(Misfit::Action)),
        (
            grant(&read, EQ, "").replace("in ?principal", "== ?principal"),
            Some(Misfit::Principal),
        ),
        (
            grant(&read, EQ, "").replace("in ?principal", "is aspis::principal in ?principal"),
            Some(Misfit::Principal),
        ),
        (
            grant(&read, EQ, "").replace(" in ?principal", ""),
            Some(Misfit::Principal),
        ),
        (
            grant(&read, EQ, "").replace("in ?principal", "== aspis::principal::\"a\""),
            Some(Misfit::Principal),
        ),
        (grant(&read, "resource", ""), Some(Misfit::Resource)),
        (
            grant(&read, "resource is org::example::box", ""),
            Some(Misfit::Resource),
        ),
        (
            grant(&read, "resource is org::example::box in ?resource", ""),
            Some(Misfit::Resource),
        ),
        (
            grant(&read, "resource == org::example::box::\"a\"", ""),
            Some(Misfit::Resource),
        ),
    ] {
        let mut templates = Templates::new();
        let answer = templates.load("t", &text);
        assert_eq!(
            answer,
            want.map_or(Ok(()), |m| Err(NoTemplate::Misfit(m))),
            "{text}"
        );
        // What isn't taken leaves nothing behind.
        assert_eq!(templates.contains("t"), want.is_none());
        assert_eq!(templates.sizes().policies, usize::from(want.is_none()));
        let compared = SCHEMAS.narrows(&text, &text);
        assert_eq!(
            compared,
            want.map_or(Ok(true), |m| Err(NoTemplate::Misfit(m))),
            "{text}"
        );
    }
    // A policy without places, and one with a place where none may be.
    for text in [
        "permit (principal, action, resource);".to_string(),
        grant(&read, EQ, "when { resource == ?resource }"),
    ] {
        let answer = Templates::new().load("t", &text);
        assert!(
            matches!(answer, Err(NoTemplate::Refused(Refused::Unreadable(_)))),
            "{answer:?}"
        );
    }
}

#[test]
fn links_go_in_and_out() {
    let mut templates = Templates::new();
    let text = grant(&among(&[READ]), EQ, "");
    templates.load("t", &text).unwrap();
    let link = |templates: &mut Templates, template: &str, id: &str| {
        templates.link(template, id, person("a"), the_box("b"))
    };
    assert_eq!(link(&mut templates, "u", "1"), Err(NoLink::NotThere));
    for n in 0..LINKS {
        assert_eq!(link(&mut templates, "t", &n.to_string()), Ok(()));
    }
    assert_eq!((templates.links(), LINKS), (128, 128));
    assert_eq!(link(&mut templates, "t", "one more"), Err(NoLink::Full));

    templates.unlink_all();
    assert_eq!(templates.links(), 0);
    assert!(templates.contains("t"));
    // Its room and its names are free again.
    for n in 0..LINKS - 1 {
        assert_eq!(link(&mut templates, "t", &n.to_string()), Ok(()));
    }
    assert_eq!(link(&mut templates, "t", "0"), Err(NoLink::NameTaken));
    assert_eq!(link(&mut templates, "t", "t"), Err(NoLink::NameTaken));
    let taken = Err(NoTemplate::Refused(Refused::NameTaken));
    assert_eq!(templates.load("t", &text), taken);
    assert_eq!(templates.load("0", &text), taken);

    templates.clear();
    assert_eq!(templates.sizes(), Size::default());
    assert_eq!((templates.links(), templates.contains("t")), (0, false));
    assert_eq!(templates.load("t", &text), Ok(()));
}

/// Half of each limit for all together, at it and one past it.
#[test]
fn all_templates_have_half_of_the_limits() {
    let read = among(&[READ]);
    let bare = grant(&read, EQ, "");
    // Signs in a comment count as words, and cost Cedar nothing.
    let words = |n: usize| format!("{bare}//{}", ";".repeat(n - 2 - count(bare.as_bytes())));
    let octets = |n: usize| format!("{bare}//{}", "x".repeat(n - 2 - bare.len()));
    let listed = |n: usize| {
        let list = vec!["principal"; n].join(",");
        grant(
            &read,
            EQ,
            &format!("when {{ [{list}].contains(principal) }}"),
        )
    };
    let full = |limit| Err(NoTemplate::Refused(Refused::Full(limit)));

    for (limit, each, of) in [
        (
            Full::Words,
            ALL_WORDS / 2,
            &words as &dyn Fn(usize) -> String,
        ),
        (Full::Octets, ALL_TEXT / 2, &octets),
        (Full::Listed, ALL_LISTED / 2, &listed),
    ] {
        let most = match limit {
            Full::Words => WORDS,
            Full::Octets => TEXT,
            _ => LISTED,
        };
        let mut templates = Templates::new();
        let mut left = each;
        let mut n = 0;
        while left > most {
            templates.load(&n.to_string(), &of(most)).unwrap();
            left -= most;
            n += 1;
        }
        if left < most {
            assert_eq!(templates.load("more", &of(left + 1)), full(limit));
        }
        assert_eq!(templates.load("rest", &of(left)), Ok(()), "{limit:?}");
        assert!(matches!(
            templates.load("one more", &listed(1)),
            Err(NoTemplate::Refused(Refused::Full(l))) if l == limit
        ));
        // After it is emptied there is room for any one.
        templates.clear();
        assert_eq!(templates.load("one more", &of(most)), Ok(()));
    }

    let mut templates = Templates::new();
    let short = grant("action in []", EQ, "");
    for n in 0..POLICIES / 2 {
        templates.load(&n.to_string(), &short).unwrap();
    }
    assert_eq!(templates.load("one more", &short), full(Full::Policies));

    let half = Size::HALF;
    assert_eq!(
        (
            half.policies,
            half.words,
            half.octets,
            half.parts,
            half.patterns,
            half.listed
        ),
        (
            POLICIES / 2,
            ALL_WORDS / 2,
            ALL_TEXT / 2,
            ALL_PARTS / 2,
            ALL_PATTERNS / 2,
            ALL_LISTED / 2
        )
    );
}

/// The three rules of a passed-on grant, each both ways (ADR 0092, proposed,
/// rule 9).
#[test]
fn whether_one_template_narrows_another() {
    let token = "when { context has token }";
    let local = "when { context.channel == \"local\" }";
    let both = "when { context has token && context.channel == \"local\" }";
    let read = among(&[READ]);
    let look = among(&[LOOK]);
    let shake = among(&[SHAKE]);
    let is = |name: &str| format!("action == {}", action(name));
    let as_group = format!("action in {}", action(READ));
    let other = among(&["org.example.kinds/1/@read"]);
    let every = among(&[
        "org.example.kinds/1/get",
        "org.example.kinds/1/tail",
        "org.example.kinds/1/notify",
        "org.example.kinds/1/newest",
        "org.example.kinds/1/count",
    ]);

    for (what, lower, upper, want) in [
        ("the same", grant(&read, EQ, ""), grant(&read, EQ, ""), true),
        (
            "== under in",
            grant(&read, EQ, ""),
            grant(&read, IN, ""),
            true,
        ),
        (
            "in under ==",
            grant(&read, IN, ""),
            grant(&read, EQ, ""),
            false,
        ),
        (
            "in under in",
            grant(&read, IN, ""),
            grant(&read, IN, ""),
            true,
        ),
        // Conditions.
        (
            "one more",
            grant(&read, EQ, token),
            grant(&read, EQ, ""),
            true,
        ),
        (
            "one less",
            grant(&read, EQ, ""),
            grant(&read, EQ, token),
            false,
        ),
        (
            "the same one",
            grant(&read, EQ, token),
            grant(&read, EQ, token),
            true,
        ),
        (
            "another",
            grant(&read, EQ, local),
            grant(&read, EQ, token),
            false,
        ),
        (
            "two under one",
            grant(&read, EQ, both),
            grant(&read, EQ, local),
            true,
        ),
        (
            "one under two",
            grant(&read, EQ, local),
            grant(&read, EQ, both),
            false,
        ),
        (
            "two in another order, apart",
            grant(&read, EQ, &format!("{local} {token}")),
            grant(&read, EQ, both),
            true,
        ),
        (
            "either of two under one",
            grant(
                &read,
                EQ,
                "when { context has token || context.channel == \"local\" }",
            ),
            grant(&read, EQ, token),
            false,
        ),
        (
            "unless isn't when",
            grant(&read, EQ, "unless { context has token }"),
            grant(&read, EQ, token),
            false,
        ),
        (
            "the same unless, and more",
            grant(
                &read,
                EQ,
                &format!("{local} unless {{ context has token }}"),
            ),
            grant(&read, EQ, "unless { context has token }"),
            true,
        ),
        (
            "a condition inside another isn't one of its own",
            grant(&read, EQ, "when { !(context has token && true) }"),
            grant(&read, EQ, token),
            false,
        ),
        (
            "a smaller number, by its form another one",
            grant(&read, EQ, "when { resource.tier < 5 }"),
            grant(&read, EQ, "when { resource.tier < 6 }"),
            false,
        ),
        // Actions.
        (
            "a method under its group",
            grant(&look, EQ, ""),
            grant(&read, EQ, ""),
            true,
        ),
        (
            "a group under its method",
            grant(&read, EQ, ""),
            grant(&look, EQ, ""),
            false,
        ),
        (
            "a method without a group",
            grant(&shake, EQ, ""),
            grant(&read, EQ, ""),
            false,
        ),
        (
            "another group",
            grant(&other, EQ, ""),
            grant(&read, EQ, ""),
            false,
        ),
        (
            "all of a group's methods",
            grant(&every, EQ, ""),
            grant(&other, EQ, ""),
            true,
        ),
        (
            "a group under all its methods",
            grant(&other, EQ, ""),
            grant(&every, EQ, ""),
            false,
        ),
        (
            "one of two",
            grant(&look, EQ, ""),
            grant(&among(&[SHAKE, LOOK]), EQ, ""),
            true,
        ),
        (
            "two under one of them",
            grant(&among(&[SHAKE, LOOK]), EQ, ""),
            grant(&look, EQ, ""),
            false,
        ),
        (
            "a group written without a list",
            grant(&look, EQ, ""),
            grant(&as_group, EQ, ""),
            true,
        ),
        (
            "and under one",
            grant(&as_group, EQ, ""),
            grant(&read, EQ, ""),
            true,
        ),
        (
            "== a method",
            grant(&is(LOOK), EQ, ""),
            grant(&read, EQ, ""),
            true,
        ),
        (
            "under == that method",
            grant(&look, EQ, ""),
            grant(&is(LOOK), EQ, ""),
            true,
        ),
        (
            "under == another",
            grant(&shake, EQ, ""),
            grant(&is(LOOK), EQ, ""),
            false,
        ),
        // `==` a group is the group itself, and none of its methods.
        (
            "a method under == a group",
            grant(&look, EQ, ""),
            grant(&is(READ), EQ, ""),
            false,
        ),
        (
            "a group under == itself",
            grant(&read, EQ, ""),
            grant(&is(READ), EQ, ""),
            false,
        ),
        (
            "== a group under itself",
            grant(&is(READ), EQ, ""),
            grant(&is(READ), EQ, ""),
            true,
        ),
        (
            "== a group under in",
            grant(&is(READ), EQ, ""),
            grant(&read, EQ, ""),
            true,
        ),
        (
            "no action at all",
            grant("action in []", EQ, ""),
            grant(&look, EQ, ""),
            true,
        ),
        (
            "under none",
            grant(&look, EQ, ""),
            grant("action in []", EQ, ""),
            false,
        ),
        // All three at once, and each of them alone wrong.
        (
            "less of all",
            grant(&look, EQ, both),
            grant(&read, IN, token),
            true,
        ),
        (
            "only the head",
            grant(&look, IN, both),
            grant(&read, EQ, token),
            false,
        ),
        (
            "only the conditions",
            grant(&look, EQ, local),
            grant(&read, IN, token),
            false,
        ),
        (
            "only the actions",
            grant(&shake, EQ, both),
            grant(&read, IN, token),
            false,
        ),
    ] {
        assert_eq!(
            SCHEMAS.narrows(&lower, &upper),
            Ok(want),
            "{what}: {lower} under {upper}"
        );
    }
}

/// An action that no fragment declares is in no group. It is only itself.
#[test]
fn an_unknown_action_is_covered_by_itself_alone() {
    let gone = among(&["org.example.shelf/1/gone"]);
    let gone = grant(&gone, EQ, "");
    assert_eq!(SCHEMAS.narrows(&gone, &gone), Ok(true));
    assert_eq!(
        SCHEMAS.narrows(&gone, &grant(&among(&[READ]), EQ, "")),
        Ok(false)
    );
    assert_eq!(
        SCHEMAS.narrows(&grant(&among(&[LOOK]), EQ, ""), &gone),
        Ok(false)
    );
}

/// A grant is shown by its template's record, and gives what the text says.
#[test]
fn a_text_and_its_record_name_the_same_actions() {
    let text = |actions: &str| {
        format!("permit (principal in ?principal, {actions}, resource == ?resource);")
    };
    let uid = |name: &str| format!("aspis::Action::\"{name}\"");
    let (look, shake, read) = (uid(LOOK), uid(SHAKE), uid(READ));
    let both = text(&format!("action in [{look}, {shake}]"));
    let same = |text: &str, record: &[&str]| unlike(text, record).unwrap();
    assert_eq!(same(&both, &[LOOK, SHAKE]), None);
    assert_eq!(same(&both, &[SHAKE, LOOK]), None);
    assert_eq!(same(&both, &[LOOK]), Some(SHAKE.into()));
    assert_eq!(same(&both, &[LOOK, SHAKE, READ]), Some(READ.into()));
    assert_eq!(same(&both, &[LOOK, SHAKE, LOOK]), Some(LOOK.into()));
    assert!(same(&both, &[]).is_some());
    // A text may say it twice, and gives it once.
    let twice = text(&format!("action in [{look}, {look}]"));
    assert_eq!(same(&twice, &[LOOK]), None);
    // A group isn't its methods, nor the other way around.
    let group = text(&format!("action in {read}"));
    assert_eq!(same(&group, &[READ]), None);
    assert!(same(&group, &[LOOK]).is_some());
    assert!(same(&text(&format!("action in [{look}]")), &[READ]).is_some());
    assert_eq!(same(&text(&format!("action == {look}")), &[LOOK]), None);
    // Behind `==` a group is itself alone, and nobody asks for it.
    let alone = text(&format!("action == {read}"));
    assert_eq!(same(&alone, &[READ]), Some(READ.into()));
    assert_eq!(same(&text("action in []"), &[]), None);
    assert_eq!(
        unlike(&text("action"), &[]),
        Err(NoTemplate::Misfit(Misfit::Action))
    );
}
