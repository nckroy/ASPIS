// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every fragment of both interface roots, loaded with Cedar (ADR 0085,
//! rules 1 and 4): each parses without a warning, they join, and what they
//! join into is what the IDL files declare, no more and no less.

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use common::{action, join, load, type_name};
use fuzz_cedar::{BASE, SETS, Set, Text};
use fuzz_gate::idl_repo::Interface;
use idl::{
    ast::{self, Attr, AttrArg, BaseType, MemberKind, Type},
    layout::KERNEL_CALLED,
};

/// The action that applies to every type, until a catalog declares it.
const DISCOVER: &str = "aspis.catalog/1/discover";

/// What the IDL files of a set declare, read here from the parsed files
/// and not from the back end.
#[derive(Default)]
struct Declared {
    /// Each action, and the groups it is in.
    actions: BTreeMap<String, BTreeSet<String>>,
    /// The actions that are groups.
    groups: BTreeSet<String>,
    /// Each object type, and its parents.
    types: BTreeMap<String, BTreeSet<String>>,
    /// Each type, and the majors it implements.
    implements: BTreeMap<String, BTreeSet<String>>,
    /// Which `name/major` declares each type.
    declares: BTreeMap<String, String>,
    /// The types that each `name/major` names on its own objects.
    names: BTreeMap<String, BTreeSet<String>>,
}

fn args<'a>(attrs: &'a [Attr], name: &str) -> &'a [AttrArg] {
    ast::attr(attrs, name)
        .and_then(|a| a.args.as_deref())
        .unwrap_or(&[])
}

fn dotted(attrs: &[Attr], name: &str) -> BTreeSet<String> {
    let name_of = |a: &AttrArg| match a {
        AttrArg::Name(n, _) => n.clone(),
        other => panic!("{name}: {other:?}"),
    };
    args(attrs, name).iter().map(name_of).collect()
}

fn members(attrs: &[Attr], name: &str, major: &str) -> BTreeSet<String> {
    let name_of = |a: &AttrArg| match a {
        AttrArg::Member(n, _) => format!("{major}/@{n}"),
        other => panic!("{name}: {other:?}"),
    };
    args(attrs, name).iter().map(name_of).collect()
}

fn declared(set: &[&Interface]) -> Declared {
    let mut d = Declared::default();
    for i in set {
        let unit = i.checked.unit();
        let header = &unit.file.interface.attrs;
        let major = format!("{}/{}", i.repo.name, i.repo.major);
        // A method the kernel takes or makes is never a Cedar action.
        let acts = !ast::has_attr(header, "kernel") && !KERNEL_CALLED.contains(&i.repo.name);
        let mut methods = 0;
        for m in unit.members() {
            match &m.kind {
                MemberKind::Method(x) if acts => {
                    methods += 1;
                    d.actions.insert(
                        format!("{major}/{}", x.name.name),
                        members(&m.attrs, "group", &major),
                    );
                }
                MemberKind::Object { fields, .. } => {
                    let name = dotted(&m.attrs, "type").pop_first().unwrap();
                    let parents = dotted(&m.attrs, "parents");
                    let names = d.names.entry(major.clone()).or_default();
                    names.extend(parents.iter().cloned());
                    names.extend(fields.iter().flat_map(|f| dotted(&f.attrs, "entity")));
                    let implements = args(&m.attrs, "implements").iter().map(|a| match a {
                        AttrArg::Interface(r) => format!("{}/{}", r.name, r.major),
                        other => panic!("implements: {other:?}"),
                    });
                    d.implements.insert(name.clone(), implements.collect());
                    d.declares.insert(name.clone(), major.clone());
                    assert!(d.types.insert(name, parents).is_none());
                }
                _ => {}
            }
        }
        if methods > 0 {
            for g in members(header, "groups", &major) {
                d.groups.insert(g.clone());
                d.actions.insert(g, BTreeSet::new());
            }
        }
    }
    d
}

impl Declared {
    /// The types an action applies to.
    fn resources(&self, name: &str) -> BTreeSet<String> {
        if self.groups.contains(name) {
            return BTreeSet::new();
        }
        let (major, _) = name.rsplit_once('/').unwrap();
        self.types
            .keys()
            .filter(|t| name == DISCOVER || self.implements[*t].contains(major))
            .cloned()
            .collect()
    }
}

fn strings<T: ToString>(items: impl IntoIterator<Item = T>) -> BTreeSet<String> {
    items.into_iter().map(|i| i.to_string()).collect()
}

fn paths<'a>(names: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    names.into_iter().map(|n| n.replace('.', "::")).collect()
}

/// Joined, each set has exactly the IDL's methods and groups as actions,
/// each in its groups and on the types that implement its interface, and
/// exactly the IDL's object types beside the built-in two.
#[test]
fn a_joined_schema_is_what_the_idl_declares() {
    for (set, actions, types) in [
        // Counted by hand from the files, so an empty reading can't pass.
        (Set::System, 381, 8),
        (Set::Fixtures, 24, 4),
        (Set::Both, 404, 12),
    ] {
        let mut want = declared(&set.interfaces());
        // `aspis.catalog/1` declares no such method yet.
        assert!(
            want.actions
                .insert(DISCOVER.into(), BTreeSet::new())
                .is_none()
        );
        assert_eq!(
            (want.actions.len(), want.types.len()),
            (actions, types),
            "{set:?}"
        );

        let texts = set.texts();
        let schema = join(&texts).unwrap_or_else(|e| panic!("{set:?}: {e}"));
        assert_eq!(
            strings(schema.actions()),
            want.actions.keys().map(|a| action(a).to_string()).collect(),
            "{set:?}"
        );
        let entities = schema.action_entities().unwrap();
        for (name, groups) in &want.actions {
            let a = action(name);
            assert_eq!(
                strings(schema.resources_for_action(&a).unwrap()),
                paths(&want.resources(name)),
                "{set:?}: {name}"
            );
            // Whoever asks is a principal, of an action that anything takes.
            let principals = strings(schema.principals_for_action(&a).unwrap());
            if want.resources(name).is_empty() {
                assert!(principals.is_empty(), "{set:?}: {name}");
            } else {
                assert_eq!(
                    principals,
                    ["aspis::principal".to_string()].into(),
                    "{name}"
                );
            }
            assert_eq!(
                strings(entities.ancestors(&a).unwrap()),
                groups.iter().map(|g| action(g).to_string()).collect(),
                "{set:?}: {name}"
            );
        }

        want.types
            .insert("aspis.principal".into(), ["aspis.group".to_string()].into());
        want.types
            .insert("aspis.group".into(), ["aspis.group".to_string()].into());
        assert_eq!(
            strings(schema.entity_types()),
            paths(want.types.keys()),
            "{set:?}"
        );
        for (t, parents) in &want.types {
            // Cedar gives every ancestor: the parents, and theirs.
            let mut all = parents.clone();
            while let Some(more) = all
                .iter()
                .flat_map(|p| &want.types[p])
                .find(|p| !all.contains(*p))
                .cloned()
            {
                all.insert(more);
            }
            assert_eq!(
                strings(schema.ancestors(&type_name(t)).unwrap()),
                paths(&all),
                "{set:?}: {t}"
            );
        }
        assert!(schema.is_complete(), "{set:?}");
    }
}

/// The committed files are these texts under comment lines, and Cedar takes
/// the files as they are. `cargo xtask idl` compares every octet.
#[test]
fn the_committed_files_parse_without_a_warning() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = 0;
    for set in [Set::System, Set::Fixtures] {
        let texts = set.texts();
        let mut read = Vec::new();
        for i in set.interfaces() {
            let of = format!("{}/{}", i.repo.name, i.repo.major);
            let path = root.join(i.repo.path.replace(".idl", ".cedarschema"));
            let Some(t) = texts.iter().find(|t| t.of == of) else {
                assert!(!path.exists(), "{} has no fragment", path.display());
                continue;
            };
            let text =
                fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let head = text.strip_suffix(&t.text).unwrap_or_else(|| {
                panic!("{} is stale: run cargo xtask idl --write", path.display())
            });
            assert!(
                head.lines().all(|l| l.is_empty() || l.starts_with("//")),
                "{head}"
            );
            let file = Text { of, text };
            assert_eq!(load(&file).1, Vec::<String>::new(), "{}", path.display());
            read.push(file);
            files += 1;
        }
        // The files join as the texts do.
        read.extend(texts.into_iter().filter(|t| t.of == BASE));
        join(&read).unwrap_or_else(|e| panic!("{set:?}: {e}"));
    }
    assert_eq!(files, 58);
}

/// A text without its annotations: the names of values (ADR 0085, rule 3).
fn without_annotations(t: &Text) -> (Text, usize) {
    let text = t.text.replace("@flags(\"", "@values(\"");
    let mut pieces = text.split("@values(\"");
    let mut text = pieces.next().unwrap().to_string();
    let mut taken = 0;
    for piece in pieces {
        text += piece.split_once("\") ").expect("an annotation ends").1;
        taken += 1;
    }
    let of = t.of.clone();
    (Text { of, text }, taken)
}

/// Takes every annotation out of Cedar's JSON form of a fragment, and
/// counts those that hold a value's names.
fn strip(v: &mut serde_json::Value) -> usize {
    use serde_json::Value;
    match v {
        Value::Object(o) => {
            let own = o.remove("annotations");
            usize::from(own.is_some_and(|a| a["values"].is_string() || a["flags"].is_string()))
                + o.values_mut().map(strip).sum::<usize>()
        }
        Value::Array(a) => a.iter_mut().map(strip).sum(),
        _ => 0,
    }
}

/// The names of an enum's values and of flags stand in an annotation, which
/// Cedar takes without a warning and gives back, and which changes nothing
/// else of a schema. No interface of ours has one yet.
#[test]
fn the_names_of_values_change_nothing_to_cedar() {
    for (set, want) in [(Set::System, 0), (Set::Fixtures, 2), (Set::Both, 2)] {
        let texts = set.texts();
        let mut annotated = 0;
        let mut bare = Vec::new();
        for t in &texts {
            let (without, taken) = without_annotations(t);
            let (f, warnings) = load(t);
            assert_eq!(warnings, Vec::<String>::new(), "{}", t.of);
            let mut with = f.to_json_value().unwrap();
            assert_eq!(strip(&mut with), taken, "{}", t.of);
            let mut plain = load(&without).0.to_json_value().unwrap();
            assert_eq!(strip(&mut plain), 0, "{}", t.of);
            assert_eq!(with, plain, "{}", t.of);
            annotated += taken;
            bare.push(without);
        }
        assert_eq!(annotated, want, "{set:?}");
        let (with, without) = (join(&texts).unwrap(), join(&bare).unwrap());
        assert_eq!(strings(with.actions()), strings(without.actions()));
        assert_eq!(
            strings(with.entity_types()),
            strings(without.entity_types())
        );
    }
}

/// Without a fragment that another names a type of, the join fails, so a
/// PDP never runs on part of a schema that it needs. A fragment that no
/// other names is left out cleanly: its own actions are gone, and nothing
/// else changes.
#[test]
fn a_missing_fragment_fails_the_join() {
    for set in SETS {
        let d = declared(&set.interfaces());
        let texts = set.texts();
        let whole = strings(join(&texts).unwrap().actions());
        let mut needed = BTreeSet::new();
        for left_out in &texts {
            let rest = texts.iter().filter(|t| t.of != left_out.of);
            let own: BTreeSet<&String> = d
                .declares
                .iter()
                .filter(|(_, by)| **by == left_out.of)
                .map(|(t, _)| t)
                .collect();
            let builtin = |of: &str| of == BASE || of == "aspis.pdp/1";
            let is_needed = rest.clone().any(|t| {
                // The built-in part names every type in `discover`.
                let names = |o: &String| {
                    builtin(&t.of)
                        || d.names.get(&t.of).is_some_and(|n| n.contains(o))
                        || d.implements[o].contains(&t.of)
                };
                // And an action that applies to anything takes a principal
                // and the context's type from it.
                let applies = d.implements.values().any(|m| m.contains(&t.of));
                own.iter().any(|o| names(o)) || builtin(&left_out.of) && applies
            });
            match join(rest) {
                Err(e) => {
                    assert!(is_needed, "{set:?} without {}: {e}", left_out.of);
                    needed.insert(left_out.of.as_str());
                }
                Ok(s) => {
                    assert!(!is_needed, "{set:?} joins without {}", left_out.of);
                    let prefix = format!("aspis::Action::\"{}/", left_out.of);
                    let kept = whole.iter().filter(|a| {
                        // `discover` has the catalog's name, and is the
                        // built-in part's until the catalog declares it.
                        if **a == action(DISCOVER).to_string() {
                            !builtin(&left_out.of)
                        } else {
                            !a.starts_with(&prefix)
                        }
                    });
                    assert_eq!(
                        strings(s.actions()),
                        kept.cloned().collect(),
                        "{}",
                        left_out.of
                    );
                }
            }
        }
        let want: &[&str] = match set {
            // The name service's directory (C23), the PDP, the policy
            // service (C33), the realm's CA and registry (C36), its people
            // (C38), its nodes (C39a) and its settings are the only object
            // types of ours yet, and the PDP's `discover` names all of them.
            // The methods of the last six apply to their own types, so they
            // need the principal's too.
            Set::System => &[
                "aspis.ca/1",
                "aspis.directory/1",
                "aspis.node/1",
                "aspis.pdp/1",
                "aspis.people/1",
                "aspis.policy/1",
                "aspis.registry/1",
                "aspis.settings/1",
            ],
            Set::Fixtures => &["org.example.kinds/1", "org.example.shelf/1", BASE],
            Set::Both => &[
                "aspis.ca/1",
                "aspis.directory/1",
                "aspis.node/1",
                "aspis.pdp/1",
                "aspis.people/1",
                "aspis.policy/1",
                "aspis.registry/1",
                "aspis.settings/1",
                "org.example.kinds/1",
                "org.example.shelf/1",
            ],
        };
        assert_eq!(needed, want.iter().copied().collect(), "{set:?}");
    }
}

/// Cedar refuses the same fragment twice, so a type or an action never has
/// two meanings.
#[test]
fn a_fragment_twice_fails_the_join() {
    let texts = Set::Both.texts();
    for t in &texts {
        assert!(join(texts.iter().chain([t])).is_err(), "{} twice", t.of);
    }
}

/// The fixture has an attribute of every kind of type that Cedar holds, so
/// the rest of these tests miss no row of ADR 0085, rule 3's table.
#[test]
fn the_box_has_every_mapped_type() {
    let shelf = fuzz_gate::idl_repo::interface("org.example.shelf", 1).unwrap();
    let unit = shelf.checked.unit();
    let member = |name: &str| {
        let m = unit.members().iter();
        &m.clone()
            .find(|m| m.name().is_some_and(|n| n.name == name))
            .unwrap()
            .kind
    };
    fn kind(t: &Type, entity: bool, member: &dyn Fn(&str) -> &'static MemberKind) -> String {
        let base = match &t.base {
            BaseType::Bool => "bool".into(),
            BaseType::Int(i) => i.word().into(),
            BaseType::Id if entity => "entity".into(),
            BaseType::Id => "id".into(),
            BaseType::Uuid => "uuid".into(),
            BaseType::String(_) => "string".into(),
            BaseType::Seq(e, _) => format!("seq<{}>", kind(e, entity, member)),
            BaseType::Ref(r) => match member(&r.name.name) {
                MemberKind::Alias { ty, .. } => kind(ty, entity, member),
                MemberKind::Enum { flags: true, .. } => "flags".into(),
                MemberKind::Enum { .. } => "enum".into(),
                MemberKind::Struct { .. } => "struct".into(),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        };
        format!("{base}{}", if t.optional { "?" } else { "" })
    }
    let MemberKind::Object { fields, .. } = member("box") else {
        panic!("no box");
    };
    let kinds: Vec<String> = fields
        .iter()
        .map(|f| kind(&f.ty, ast::has_attr(&f.attrs, "entity"), &member))
        .collect();
    assert_eq!(
        kinds,
        [
            "bool",
            "u8",
            "u32",
            "i64",
            "u64",
            "string",
            "uuid",
            "id",
            "entity",
            "enum",
            "flags",
            "seq<string>",
            "struct",
            "seq<struct>",
            "seq<entity>?"
        ]
    );
}
