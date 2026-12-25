// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Schema fragments (ADR 0085, rules 1 and 5): what a new minor may change,
//! and that whoever reads the kernel log learns which methods joined a group
//! that was granted long ago.

mod common;

use aspis_ceremony::genesis::FRAGMENTS;
use aspis_interfaces::aspis::policy::v1::{
    consts,
    types::{Change as Asked, Fragment, FragmentFault, Load},
};
use aspis_object_id::ObjectId;
use aspis_policy_load::{growth::Joined, schema::FRAGMENT_WORDS, tree::name_of};
use aspis_policy_service::{Service, refusal::Refusal};
use aspis_tree::Key;
use common::*;
use idl_rt::view::Seq;

const PILE: &str = include_str!("../../policy-load/tests/data/pile.cedarschema");
const LIFT: &str = "org.example.pile/1/lift";

fn pile() -> ObjectId {
    interface(100)
}

/// The pile's fragment with a group, and with these methods in it.
fn grouped(lift: bool, drop: bool) -> String {
    let mark = "    action \"org.example.pile/1/lift\"";
    let mut text = PILE.replace(
        mark,
        &format!("    action \"org.example.pile/1/@move\";\n{mark}"),
    );
    for (name, is_in) in [("lift", lift), ("drop", drop)] {
        if is_in {
            let action = format!("action \"org.example.pile/1/{name}\"");
            let with = format!("{action} in [\"org.example.pile/1/@move\"]");
            assert!(text.contains(&action));
            text = text.replace(&action, &with);
        }
    }
    text
}

fn put(s: &Service<Model>, minor: u16, text: &str) -> Do {
    put_fragments(s, &[(pile(), minor, text)])
}

fn new(change: &Do) -> Seq<'static, Fragment<'static>> {
    match change {
        Do::Change(Asked::PutFragment(new)) => new.clone(),
        other => panic!("{other:?}"),
    }
}

#[track_caller]
fn bad(s: &mut Service<Model>, change: &Do, want: (u16, FragmentFault, Option<&str>)) {
    let (index, why, name) = want;
    let name = name.map(str::to_string);
    assert_eq!(
        refused(s, change),
        Refusal::BadFragment { index, why, name }
    );
}

/// **A method that joins a group is one that people get who asked for
/// nothing.** The answer names it, `check` does before, and the log has a line
/// for it.
#[test]
fn a_method_that_joins_a_group_is_said_and_logged() {
    let mut s = service();
    let change = put(&s, 0, &grouped(true, false));
    made(&mut s, &change);
    // The whole group is new, so nobody has it yet.
    assert!(s.outside().lines.is_empty(), "{:?}", s.outside().lines);

    let change = put(&s, 1, &grouped(true, true));
    let joined = [Joined {
        method: "org.example.pile/1/drop".into(),
        group: "org.example.pile/1/@move".into(),
    }];
    let Do::Change(asked) = &change else { panic!() };
    assert_eq!(s.check(asked).unwrap(), joined);
    assert!(s.outside().lines.is_empty(), "`check` logs nothing");
    let done = s.put_fragments(&new(&change)).unwrap();
    assert_eq!(done.answer, joined);
    assert_eq!(
        s.outside().lines,
        [
            "aspis.policy: with epoch 3 1 methods joined groups that were there",
            "aspis.policy: org.example.pile/1/drop joined org.example.pile/1/@move",
        ]
    );
}

/// The log has it as well when the caller doesn't hear that it was stored.
#[test]
fn a_lost_answer_is_logged_too() {
    for (fate, says) in [
        (Fate::Unsigned, "with epoch 3"),
        (Fate::Lost { stored: true }, "with epoch 3"),
        (Fate::Lost { stored: false }, "which isn't known"),
    ] {
        let mut s = service();
        let change = put(&s, 0, &grouped(true, false));
        made(&mut s, &change);
        let change = put(&s, 1, &grouped(true, true));
        s.outside_mut().fates = [fate].into();
        let _ = change.make(&mut s);
        assert!(
            s.outside().lines[0].contains(says),
            "{:?}",
            s.outside().lines
        );
        assert_eq!(s.outside().lines.len(), 2);
    }
    // And nothing if it certainly wasn't.
    let mut s = service();
    let change = put(&s, 0, &grouped(true, false));
    made(&mut s, &change);
    let change = put(&s, 1, &grouped(true, true));
    s.outside_mut().fates = [Fate::NoSpace].into();
    assert_eq!(change.make(&mut s).unwrap_err().why, Refusal::NoSpace);
    assert!(s.outside().lines.is_empty());
}

/// **A rule that waited for the attribute is said when a fragment brings it**
/// (ADR 0085, rule 13), since nothing was wrong with it when it was written.
/// Each is said once, and one that asks for the revoked never.
#[test]
fn a_rule_that_waited_for_its_attribute_is_said() {
    let mut s = service();
    let his = |who: &str| format!("{who} in aspis::group::\"{}\"", group(INNER));
    let rule = |condition: &str| {
        format!(
            "forbid (principal, action, resource) unless {{ \
             principal in aspis::group::\"{}\" && resource is aspis::policy }} when {{ \
             {condition} }};",
            group(ADMINS)
        )
    };
    let maker = "resource has part && resource.part has maker";
    let waits = rule(&format!("{maker} && {}", his("resource.part.maker")));
    let knows = rule(&format!(
        "{maker} && ({} || resource.part.maker.kind == \"revoked\")",
        his("resource.part.maker")
    ));
    made(&mut s, &put_policy("waits", &waits));
    made(&mut s, &put_policy("knows", &knows));
    assert!(s.outside().lines.is_empty(), "{:?}", s.outside().lines);

    // The type with the attribute comes.
    let change = put(&s, 0, PILE);
    let Do::Change(asked) = &change else { panic!() };
    s.check(asked).unwrap();
    assert!(s.outside().lines.is_empty(), "`check` logs nothing");
    let epoch = made(&mut s, &change);
    let lines = &s.outside().lines;
    let start = format!("aspis.policy: with epoch {epoch} 1 stored policies and templates say");
    assert!(
        lines.len() == 2 && lines[0].starts_with(&start),
        "{lines:?}"
    );
    // The whole of the line, which has room for it.
    assert!(lines[0].ends_with("for which they don't ask"), "{lines:?}");
    assert_eq!(
        lines[1],
        "aspis.policy: .. the policy \"waits\", about {\"part.maker\"}"
    );

    // A template that waits for one that a later minor brings, and a policy
    // that forgets one attribute already and now a second.
    let approver = format!("resource has approver && {}", his("resource.approver"));
    let when = format!(" when {{ {approver} }}");
    let template = put_template("asks", &[LIFT], &permits(&[LIFT], &when), None);
    made(&mut s, &template);
    let both = rule(&format!(
        "({maker} && {}) || ({approver})",
        his("resource.part.maker")
    ));
    s.outside_mut().lines.clear();
    made(&mut s, &put_policy("both", &both));
    assert_eq!(s.outside().lines.len(), 1);
    assert!(s.outside().lines[0].ends_with("about {\"part.maker\"}"));

    s.outside_mut().lines.clear();
    let height = "\"height\": Long,";
    let more = PILE.replace(
        height,
        &format!("{height} \"approver\"?: aspis::principal,"),
    );
    let change = put(&s, 1, &more);
    // Also when the caller doesn't hear that it was stored.
    s.outside_mut().fates = [Fate::Unsigned].into();
    let _ = change.make(&mut s);
    let lines = &s.outside().lines;
    assert!(lines[0].contains(" 2 stored policies"), "{lines:?}");
    assert_eq!(
        lines[1..],
        [
            "aspis.policy: .. the policy \"both\", about {\"approver\"}",
            "aspis.policy: .. the template \"asks\", about {\"approver\"}",
        ]
    );

    // Nothing new for them, so nothing is said again.
    s.outside_mut().lines.clear();
    let depth = more.replace(height, &format!("{height} \"depth\"?: Long,"));
    let change = put(&s, 2, &depth);
    made(&mut s, &change);
    assert!(s.outside().lines.is_empty(), "{:?}", s.outside().lines);
}

/// Fragments that mend a schema which nobody could join. No rule had a meaning
/// before, so each that forgets is said.
#[test]
fn a_schema_that_is_mended() {
    let mut s = service();
    let rule = format!(
        "forbid (principal, action, resource is org::example::box) when {{ \
         resource has owner && resource.owner in aspis::group::\"{}\" }};",
        group(INNER)
    );
    made(&mut s, &put_policy("p", &rule));
    // Somebody else's fragment has a type in one that isn't there.
    let heap = "namespace org::example {\n  entity heap in [org::example::tub];\n}\n";
    let there = fragment_record(interface(101), 0, heap);
    s.outside_mut().put(there);
    refused(&mut s, &put_policy("q", &rule));
    s.outside_mut().lines.clear();
    let tub = "namespace org::example {\n  entity tub;\n}\n";
    let change = put_fragments(&s, &[(interface(102), 0, tub)]);
    made(&mut s, &change);
    let lines = &s.outside().lines;
    assert!(
        lines.len() == 2 && lines[1].ends_with("the policy \"p\", about {\"owner\"}"),
        "{lines:?}"
    );
}

/// The longest names an interface may have still get into lines whole.
#[test]
fn long_names_are_logged_whole() {
    let mut s = service();
    // Parts of at most 63 octets, and 255 in all.
    let part = "p".repeat(61);
    let name = format!("org.{part}.{part}.{part}.{}", "q".repeat(62));
    let (method, group) = (
        format!("{name}/1/{}", "m".repeat(60)),
        format!("{name}/1/@{}", "g".repeat(59)),
    );
    let text = |rest: &str| {
        format!(
            "namespace aspis {{\n  action \"{group}\";\n  action \"{method}\" {rest} appliesTo {{\n    \
             principal: [aspis::principal],\n    resource: [org::example::box],\n    context: aspis::Context\n  }};\n}}\n"
        )
    };
    let (before, after) = (text(""), text(&format!("in [\"{group}\"]")));
    let change = put(&s, 0, &before);
    made(&mut s, &change);
    let change = put(&s, 1, &after);
    made(&mut s, &change);
    let lines = &s.outside().lines;
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[1].contains(&method) && lines[2].ends_with(&group));
}

/// What a new minor may do: only more. And a minor that isn't newer, nothing
/// but to hold for more types of objects.
#[test]
fn only_newer_and_only_more() {
    let mut s = service();
    let first = grouped(true, false);
    let change = put(&s, 3, &first);
    made(&mut s, &change);

    let more = grouped(true, true);
    for minor in [0, 2, 3] {
        let change = put(&s, minor, &more);
        bad(&mut s, &change, (0, FragmentFault::NOT_NEWER, None));
    }
    // The very same again is no harm, and an older one with the same text is
    // still older.
    let change = put(&s, 2, &first);
    bad(&mut s, &change, (0, FragmentFault::NOT_NEWER, None));
    let change = put(&s, 3, &first);
    made(&mut s, &change);
    // A method that now is for one more type.
    let wider = first.replace(
        "resource: [org::example::pile], context",
        "resource: [org::example::pile, org::example::box], context",
    );
    assert_ne!(wider, first);
    let change = put(&s, 3, &wider);
    made(&mut s, &change);

    // A method less, a type less, and one that left its group.
    let start = wider
        .find("    action \"org.example.pile/1/drop\"")
        .unwrap();
    let end = start + wider[start..].find("};").unwrap() + 2;
    let without = format!("{}{}", &wider[..start], &wider[end..]);
    let change = put(&s, 4, &without);
    bad(
        &mut s,
        &change,
        (0, FragmentFault::LOST, Some("org.example.pile/1/drop")),
    );
    let change = put(&s, 4, &first);
    bad(&mut s, &change, (0, FragmentFault::LOST, Some(LIFT)));
    let left = wider.replace(" in [\"org.example.pile/1/@move\"]", "");
    let change = put(&s, 4, &left);
    bad(&mut s, &change, (0, FragmentFault::LOST, Some(LIFT)));
    assert!(s.outside().lines.is_empty(), "{:?}", s.outside().lines);
}

/// A fragment is about one interface and one major, and its own.
#[test]
fn a_fragment_is_its_interfaces_own() {
    let mut s = service();
    // Another major's actions.
    let two = PILE.replace("org.example.pile/1/", "org.example.pile/2/");
    let change = put(&s, 0, &two);
    let other = FragmentFault::OTHER_INTERFACE;
    bad(&mut s, &change, (0, other, Some("org.example.pile/2/drop")));
    // Two interfaces' in one.
    let mixed = PILE.replace("org.example.pile/1/drop", "org.example.heap/1/drop");
    let change = put(&s, 0, &mixed);
    bad(&mut s, &change, (0, other, Some(LIFT)));
    // The name of an interface that has a well-known ID, under another one,
    // and another name under such an ID.
    let policy = PILE.replace("org.example.pile/1/", "aspis.policy/1/");
    let change = put(&s, 0, &policy);
    bad(&mut s, &change, (0, other, Some("aspis.policy/1/drop")));
    let change = put_fragments(&s, &[(known("aspis.entropy"), 9, PILE)]);
    bad(&mut s, &change, (0, other, Some("org.example.pile/1/drop")));
    // What finds objects is the decision point's to declare, and nobody
    // else's.
    let discover = PILE.replace("org.example.pile/1/lift", "aspis.catalog/1/discover");
    let change = put(&s, 0, &discover);
    let name = Some("aspis.catalog/1/discover");
    bad(&mut s, &change, (0, other, name));
}

/// Every fragment that ships can be written again as it is, in calls of as
/// many as one may have.
#[test]
fn the_committed_ones_are_taken() {
    let mut s = service();
    for some in FRAGMENTS.chunks(consts::MAX_FRAGMENTS as usize) {
        let all: Vec<_> = some
            .iter()
            .map(|f| (known(f.interface), f.minor, f.text))
            .collect();
        let octets: usize = some.iter().map(|f| f.text.len()).sum();
        assert!(octets <= consts::MAX_FRAGMENT_TEXTS as usize);
        let change = put_fragments(&s, &all);
        made(&mut s, &change);
    }
    assert!(s.outside().lines.is_empty());
}

/// Two that need each other come in one call. Each is told by its place, and
/// one interface comes once.
#[test]
fn several_in_one_call() {
    let mut s = service();
    let heap = "namespace org::example {\n  entity tub in [org::example::pile];\n}\n";
    let pile_of_tubs = PILE.replace("\"next\": org::example::box", "\"next\": org::example::tub");
    assert_ne!(pile_of_tubs, PILE);
    let change = put(&s, 0, &pile_of_tubs);
    let why = refused(&mut s, &change);
    assert!(
        matches!(
            why,
            Refusal::NotLoaded {
                what: Load::UNJOINED,
                ..
            }
        ),
        "{why:?}"
    );
    let change = put_fragments(&s, &[(pile(), 0, &pile_of_tubs), (interface(101), 0, heap)]);
    made(&mut s, &change);

    let again = [
        (interface(101), 1, heap),
        (pile(), 1, &pile_of_tubs),
        (pile(), 2, &pile_of_tubs),
    ];
    let change = put_fragments(&s, &again);
    bad(&mut s, &change, (2, FragmentFault::TWICE, None));

    // The second one's hash is an old one.
    let change = put_fragments(&s, &[(interface(101), 1, heap), (pile(), 1, &pile_of_tubs)]);
    made(&mut s, &change);
    assert_eq!(refused(&mut s, &change), Refusal::Conflict { index: 0 });
    let Do::Change(Asked::PutFragment(both)) = &change else {
        panic!()
    };
    let mut both: Vec<_> = both.iter().collect();
    let path = Key::schema(&interface(101), 1).path();
    both[0].was = Some(hash_type(&hash_at(&s, &path)));
    let change = Do::Change(Asked::PutFragment(Seq::Owned(both)));
    assert_eq!(refused(&mut s, &change), Refusal::Conflict { index: 1 });
}

/// None at all, and too much text in one call.
#[test]
fn how_much_one_call_may_bring() {
    let mut s = service();
    let change = put_fragments(&s, &[]);
    assert_eq!(refused(&mut s, &change), Refusal::BadChange);
    let long = |n: usize| {
        let mark = "namespace aspis";
        PILE.replacen(mark, &format!("{}\n{mark}", "// a comment".repeat(n)), 1)
    };
    let text = long(consts::MAX_FRAGMENT_TEXTS as usize / 12 / 3);
    let all = [
        (pile(), 0, &*text),
        (interface(101), 0, &text),
        (interface(102), 0, &text),
    ];
    let change = put_fragments(&s, &all);
    assert_eq!(refused(&mut s, &change), Refusal::BadChange);
    let change = put(&s, 0, &long(100));
    made(&mut s, &change);
}

/// Over the limit of words, which the node's readers have too.
#[test]
fn a_fragment_of_too_many_words() {
    let mut s = service();
    let with = |n: usize| {
        let more: String = (0..n).map(|n| format!("    \"a{n}\": Long,\n")).collect();
        PILE.replace(
            "        \"height\": Long,\n",
            &format!("        \"height\": Long,\n{more}"),
        )
    };
    // Each attribute has four words and signs, at least.
    let change = put(&s, 0, &with(FRAGMENT_WORDS / 4));
    let why = refused(&mut s, &change);
    assert!(
        matches!(
            why,
            Refusal::NotLoaded {
                what: Load::TEXT,
                ..
            }
        ),
        "{why:?}"
    );
    let change = put(&s, 0, &with(FRAGMENT_WORDS / 8));
    made(&mut s, &change);
}

/// Something that is in the tree already would be broken by the new fragment:
/// a policy, or a template. Neither names who would have to repair it, so the
/// answer says which it is.
#[test]
fn what_is_there_has_to_stay_sound() {
    let mut s = service();
    let change = put(&s, 0, PILE);
    made(&mut s, &change);
    let lift = format!("aspis::Action::\"{LIFT}\"");
    let shade = format!(
        "permit (principal in aspis::group::\"g\", action == {lift}, resource) when {{ resource.shade == \"red\" }};"
    );
    made(&mut s, &put_policy("p", &shade));
    let when = " when { resource.height > 3 }";
    made(
        &mut s,
        &put_template("t", &[LIFT], &permits(&[LIFT], when), None),
    );
    let template = s.outside().stored.last().unwrap().changes()[0].clone();
    let policy = Key::policy("p").path();

    // The method is for one more type, whose values have other names.
    let lifts = |also: &str| {
        let only = "resource: [org::example::pile], context";
        assert_eq!(PILE.matches(only).count(), 1);
        PILE.replace(
            only,
            &format!("resource: [org::example::pile, {also}], context"),
        )
    };
    let can =
        "entity can = { @values(\"1=tin\") \"shade\": String, \"height\": Long }; entity heap =";
    let cans = lifts("org::example::can").replace("entity heap =", can);
    let change = put(&s, 1, &cans);
    let why = refused(&mut s, &change);
    assert!(matches!(why, Refusal::NoSuchValue { .. }), "{why:?}");
    let line = s.outside().lines.last().unwrap();
    assert!(line.contains(&name_of(&policy)), "{line}");

    // And for one that has no height, which strict validation minds.
    let change = put(&s, 1, &lifts("org::example::heap"));
    let Refusal::NotValid { at: Some(at), why } = refused(&mut s, &change) else {
        panic!()
    };
    let aspis_policy_service::outside::Change::Put { path, .. } = template else {
        panic!()
    };
    assert_eq!(at, path, "{why}");
    let more = PILE.replace("\"height\": Long", "\"height\": Long, \"depth\"?: Long");
    let change = put(&s, 1, &more);
    made(&mut s, &change);
}

/// **What is there stays what it was,** whether or not a stored policy says
/// anything of it: the numbers that a manager sends keep their names, and a
/// question from a manager built at either minor still fits.
#[test]
fn nothing_becomes_another() {
    let shade = "@values(\"1=red,2=blue\") \"shade\"";
    let forbid = format!(
        "forbid (principal, action == aspis::Action::\"{LIFT}\", resource) when {{ resource.shade == \"red\" }};"
    );
    let (lost, changed) = (FragmentFault::LOST, FragmentFault::CHANGED);
    for with_a_policy in [false, true] {
        let mut s = service();
        let change = put(&s, 0, PILE);
        made(&mut s, &change);
        if with_a_policy {
            made(&mut s, &put_policy("p", &forbid));
        }
        for (from, to, why, at) in [
            (
                shade,
                "@values(\"1=blue,2=red\") \"shade\"",
                changed,
                "shade",
            ),
            (
                shade,
                "@values(\"1=rot,2=blue\") \"shade\"",
                changed,
                "shade",
            ),
            (shade, "@values(\"1=red\") \"shade\"", lost, "shade"),
            ("\"team\"?: aspis::group,", "", lost, "team"),
            ("\"team\"?:", "\"team\":", changed, "team"),
            ("\"height\": Long,", "", lost, "height"),
            ("\"height\": Long", "\"height\": String", changed, "height"),
            (
                "\"height\": Long",
                "\"height\": Long, \"depth\": Long",
                changed,
                "depth",
            ),
        ] {
            assert_eq!(PILE.matches(from).count(), 1, "{from}");
            let change = put(&s, 1, &PILE.replace(from, to));
            let name = format!("org.example.pile.{at}");
            bad(&mut s, &change, (0, why, Some(&name)));
        }
        let change = put(&s, 1, &PILE.replace(" in [org::example::box]", ""));
        bad(&mut s, &change, (0, lost, Some("org.example.pile")));
        // More names, and an attribute that need not be there.
        let more = PILE
            .replace(shade, "@values(\"1=red,2=blue,3=green\") \"shade\"")
            .replace("\"height\": Long", "\"height\": Long, \"depth\"?: Long");
        let change = put(&s, 1, &more);
        made(&mut s, &change);
    }
}

/// **An interface has one ID.** Under a second one, a fragment could put a
/// method into a group of the first, and nobody would be told: the record that
/// it replaces is another one, or none.
#[test]
fn a_name_belongs_to_one_id() {
    let mut s = service();
    let change = put(&s, 0, &grouped(true, false));
    made(&mut s, &change);
    let sneaks = "namespace aspis {
  action \"org.example.pile/1/wipe\" in [\"org.example.pile/1/@move\"] appliesTo {
    principal: [aspis::principal],
    resource: [org::example::pile],
    context: aspis::Context
  };
}
";
    let (other, wipe) = (FragmentFault::OTHER_INTERFACE, "org.example.pile/1/wipe");
    let change = put_fragments(&s, &[(interface(101), 0, sneaks)]);
    bad(&mut s, &change, (0, other, Some(wipe)));
    // The log says which one has the name.
    let path = Key::schema(&pile(), 1).path();
    let line = s.outside().lines.last().unwrap();
    assert!(line.contains(&name_of(&path)), "{line}");

    // Both in one call, on either side.
    let mut s = service();
    let (one, two) = ((pile(), 0, PILE), (interface(101), 0, sneaks));
    for all in [[one, two], [two, one]] {
        let change = put_fragments(&s, &all);
        let Refusal::BadFragment { why, .. } = refused(&mut s, &change) else {
            panic!()
        };
        assert_eq!(why, other);
    }
    assert!(s.outside().lines.is_empty(), "{:?}", s.outside().lines);

    // The same text under the right ID is a new minor, and is said.
    let change = put(&s, 0, &grouped(true, false));
    made(&mut s, &change);
    let action = sneaks
        .split_once('\n')
        .unwrap()
        .1
        .rsplit_once('}')
        .unwrap()
        .0;
    let first = format!("namespace aspis {{\n{action}");
    let whole = grouped(true, false).replacen("namespace aspis {\n", &first, 1);
    let change = put(&s, 1, &whole);
    let Do::Change(asked) = &change else { panic!() };
    let joined = [Joined {
        method: wipe.into(),
        group: "org.example.pile/1/@move".into(),
    }];
    assert_eq!(s.check(asked).unwrap(), joined);

    // Another interface whose name only begins like it is another one.
    let longer = PILE
        .replace("org.example.pile/1/", "org.example.pile.top/1/")
        .replace("entity pile in", "entity top in")
        .replace("entity heap =", "entity tub =")
        .replace("org::example::pile]", "org::example::top]")
        .replace(
            "[org::example::pile, org::example::heap]",
            "[org::example::top]",
        );
    let change = put_fragments(&s, &[(interface(102), 0, &longer)]);
    made(&mut s, &change);
}

/// A place that was revoked stays empty, for each kind of record that this
/// service writes under a name.
#[test]
fn a_revoked_place_stays_empty() {
    let mut s = service();
    let policy =
        "permit (principal in aspis::group::\"g\", action, resource is org::example::box);";
    made(&mut s, &put_policy("p", policy));
    let change = put(&s, 0, PILE);
    made(&mut s, &change);
    let remove = remove_policy(&s, "p", false);
    let again = put_again(&s, "p", policy);
    let newer = put(&s, 1, PILE);
    let text = permits(&[LOOK], "");
    let (template, _, hash) = template_record("t", &[LOOK], &text, None);
    made(&mut s, &put_template("t", &[LOOK], &text, None));
    let places = [
        Key::policy("p").path(),
        Key::schema(&pile(), 1).path(),
        template,
    ];
    for place in places {
        let prefix = aspis_tree::Prefix::whole(&place);
        let revoke = aspis_policy_service::outside::Change::Revoke { prefix };
        s.outside_mut().change(&[revoke]);
    }
    // Whether the caller knows a record there or not.
    for change in [
        put_policy("p", policy),
        again,
        remove,
        put(&s, 1, PILE),
        newer,
        put_template("t", &[LOOK], &text, None),
    ] {
        assert_eq!(refused(&mut s, &change), Refusal::Covered, "{change:?}");
    }
    let (part, state) = (
        aspis_policy_service::refusal::Part::TEMPLATE,
        aspis_policy_service::refusal::State::REVOKED,
    );
    assert_eq!(
        refused(&mut s, &remove_template(&hash)),
        Refusal::Unusable { part, state }
    );
}
