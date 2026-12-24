// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The static set and the schema, each built whole from a tree. What was
//! there before, and which templates were loaded, has no part in it.

mod common;

use aspis_object_id::Class;
use aspis_policy::{
    Records,
    records::Each,
    shipped::{EXTERNAL_PRINCIPALS, SHIPPED, TOKEN_CEILING},
};
use aspis_policy_load::{
    ALL_LISTED, ALL_PATTERNS, ALL_TEXT, ALL_WORDS, Full, Kind, LISTED, PATTERNS, Policies, Refused,
    Schemas, Templates, WORDS, count,
    schema::{FRAGMENTS, Fault, NoSchema},
    tree::{Building, STATICS, Statics, Step, Stopped, name_of, path_of, template_name},
};
use aspis_tree::{
    Hash, Path, Prefix,
    key::Key,
    record::{Entry, SchemaFragment, encode},
};
use aspis_tree_replica::{Damaged, tree::Held};
use common::{committed, realm};
use idl_rt::view::Unknown;
use realm::{Flat, Rng, group, policy, shipped, template};

const PERMIT: &str = "permit (principal, action, resource);";

/// A fragment under an interface's ID that is made from `n`.
fn fragment(n: usize, text: &str) -> (Path, Vec<u8>) {
    let interface = realm::id(0x50_0000 + n as u64, Class::INTERFACE);
    let record = encode(&Entry::Schema(SchemaFragment {
        interface: interface.octets(),
        major: 1,
        minor: 0,
        text: text.into(),
        unknown_: Unknown::default(),
    }));
    (Key::schema(&interface, 1).path(), record.unwrap())
}

/// The policies of a set, in the order of their names, by what Cedar has.
fn all(set: &Statics) -> Vec<(String, String)> {
    let policies = set.set().policies();
    let mut all: Vec<_> = policies
        .map(|p| (p.id().to_string(), p.to_string()))
        .collect();
    all.sort();
    all
}

#[test]
fn the_set_is_what_the_tree_holds() {
    let administrators = group(1);
    let mut tree = Flat::default();
    assert!(Statics::whole(&tree).unwrap().set().is_empty());

    for text in SHIPPED {
        tree.put(shipped(&text, administrators));
    }
    // Nothing else of tree 3 is a policy.
    let (path, record, _) = template("a-template", &["aspis.pdp/1/evaluate"], None);
    tree.put((path, record));
    tree.put(fragment(0, "namespace aspis { }"));
    tree.put(realm::active(realm::person(1), &[administrators]));
    let set = Statics::whole(&tree).unwrap();
    assert_eq!(set.sizes().policies, SHIPPED.len());
    let ceiling = Key::policy(TOKEN_CEILING.name).path();
    let found = all(&set);
    let ceiling = found.iter().find(|(id, _)| *id == name_of(&ceiling));
    assert!(ceiling.is_some_and(|(_, text)| text.contains("containsAny")));

    // A revoked one is gone, and so is one in a revoked branch.
    let external = Key::policy(EXTERNAL_PRINCIPALS.name).path();
    tree.revoke(Prefix::whole(&external));
    let set = Statics::whole(&tree).unwrap();
    assert_eq!(set.sizes().policies, SHIPPED.len() - 1);
    tree.revoke(Prefix::new(&external, 16).unwrap());
    assert!(Statics::whole(&tree).unwrap().set().is_empty());
}

#[test]
fn a_path_is_a_name() {
    let path = Key::policy("a").path();
    let name = name_of(&path);
    assert_eq!(name.len(), 66);
    assert!(name.starts_with("0302"));
    assert_eq!(path_of(&name), Some(path));
    for wrong in [
        "",
        &name[1..],
        &format!("{name}0"),
        &name.replacen('0', "O", 1),
        &format!("{}A", &name[..65]),
        // No tree has this number.
        &format!("ff{}", &name[2..]),
    ] {
        assert_eq!(path_of(wrong), None, "{wrong}");
    }
    let hash = Hash::from_octets([7; 32]);
    assert_eq!(
        path_of(&template_name(&hash)),
        Some(Key::template(&hash).path())
    );
}

#[test]
fn what_stops_the_set_is_named() {
    let mut tree = Flat::default();
    for n in 0..STATICS {
        tree.put(policy(&format!("policy-{n}"), PERMIT));
    }
    assert_eq!(STATICS, 48);
    assert_eq!(Statics::whole(&tree).unwrap().sizes().policies, STATICS);
    // Markers don't count.
    tree.revoke(Prefix::whole(&Key::policy("gone").path()));
    assert!(Statics::whole(&tree).is_ok());
    tree.put(policy("one-more", PERMIT));
    assert_eq!(Statics::whole(&tree).err(), Some(Stopped::TooMany));

    // One that Cedar can't read, among good ones: none is loaded.
    let mut tree = Flat::default();
    tree.put(shipped(&TOKEN_CEILING, group(1)));
    let bad = policy(
        "bad",
        "forbid (principal, action, resource) when { principal.. };",
    );
    tree.put(bad.clone());
    let why = Statics::whole(&tree).err();
    assert!(
        matches!(&why, Some(Stopped::Policy(at, Refused::Unreadable(_))) if *at == bad.0),
        "{why:?}"
    );
    // A template isn't a static policy.
    tree.put(policy(
        "bad",
        "permit (principal in ?principal, action, resource);",
    ));
    assert!(matches!(Statics::whole(&tree), Err(Stopped::Policy(..))));

    // Whoever reads it knows which one it is.
    let says = |tree: &Flat| Statics::whole(tree).unwrap_err().to_string();
    let at = format!("the static policy at {}: unreadable: ", name_of(&bad.0));
    assert!(says(&tree).starts_with(&at), "{}", says(&tree));

    // A record that isn't one.
    tree.put((bad.0, vec![0xff; 40]));
    assert_eq!(Statics::whole(&tree).err(), Some(Stopped::Record(bad.0)));
    let at = format!("the record at {} can't be read", name_of(&bad.0));
    assert_eq!(says(&tree), at);
    assert_eq!(Stopped::TooMany.to_string(), "more than 48 static policies");
    // And one that says another name than its key.
    tree.put((bad.0, policy("good", PERMIT).1));
    assert_eq!(Statics::whole(&tree).err(), Some(Stopped::Record(bad.0)));
}

/// 48 policies take 48 steps. Between two of them the rest of the tree may
/// change, but no policy that is still to be read.
#[test]
fn a_set_is_built_a_text_at_a_time() {
    let mut tree = Flat::default();
    for n in 0..STATICS {
        tree.put(policy(&format!("policy-{n}"), PERMIT));
    }
    let whole = all(&Statics::whole(&tree).unwrap());
    let mut steps = 0;
    let mut building = Building::begin(&tree).unwrap();
    let from = building.sources().clone();
    let built = loop {
        steps += 1;
        assert!(steps <= STATICS);
        tree.put(realm::active(realm::person(steps as u64), &[]));
        assert_eq!(*building.sources(), Statics::sources(&tree).unwrap());
        building = match building.step(&tree).unwrap() {
            Step::More(building) => building,
            Step::Whole(built) => break built,
        };
    };
    assert_eq!((steps, from.len()), (STATICS, STATICS));
    assert_eq!(all(&built), whole);

    // An empty tree's is whole at once.
    let nothing = Building::begin(&Flat::default()).unwrap();
    assert!(nothing.sources().is_empty());
    assert!(matches!(nothing.step(&Flat::default()), Ok(Step::Whole(_))));

    // The one that comes next has another text, or is gone.
    let next = *tree
        .records
        .range(Key::Policy([0; 31]).path()..)
        .next()
        .unwrap()
        .0;
    let kept = tree.clone();
    let other = (0..STATICS).map(|n| {
        policy(
            &format!("policy-{n}"),
            "permit (principal, action, resource) ;",
        )
    });
    tree.put(other.clone().find(|p| p.0 == next).unwrap());
    assert_ne!(Statics::sources(&tree).unwrap(), from);
    let begun = || Building::begin(&kept).unwrap();
    assert_eq!(begun().step(&tree).err(), Some(Stopped::Changed));
    tree.revoke(Prefix::whole(&next));
    assert_eq!(begun().step(&tree).err(), Some(Stopped::Changed));
    assert_eq!(begun().step(&Broken).err(), Some(Stopped::Damaged));
}

/// A tree in memory that isn't what it was.
struct Broken;

impl Records for Broken {
    fn get(&self, _: &Path) -> Result<Held<'_>, Damaged> {
        Err(Damaged)
    }

    fn walk<'a>(&'a self, _: Prefix, _: Option<Path>, _: Each<'_, 'a>) -> Result<(), Damaged> {
        Err(Damaged)
    }
}

#[test]
fn a_damaged_tree_gives_nothing() {
    assert_eq!(Statics::whole(&Broken).err(), Some(Stopped::Damaged));
    assert_eq!(Schemas::whole(&Broken).err(), Some(Stopped::Damaged));
}

#[test]
fn the_schema_is_what_the_tree_holds() {
    let mut tree = Flat::default();
    let lacks = Stopped::Schema(NoSchema::Lacks("aspis.principal"));
    assert_eq!(Schemas::whole(&tree).err(), Some(lacks));
    for (n, text) in committed().iter().enumerate() {
        tree.put(fragment(n, text));
    }
    let schemas = Schemas::whole(&tree).unwrap();
    let from = Schemas::sources(&tree).unwrap();
    assert_eq!(from.len(), committed().len());
    // A policy is no part of it.
    tree.put(policy("p", PERMIT));
    assert_eq!(Schemas::sources(&tree).unwrap(), from);
    assert!(schemas.action("aspis.pdp/1/evaluate").is_some());
    assert!(schemas.object_type("aspis.directory").is_some());

    let bad = fragment(1_000, "namespace a { entity b = { \"{\": Long }; }");
    tree.put(bad.clone());
    assert_ne!(Schemas::sources(&tree).unwrap(), from);
    let why = Schemas::whole(&tree).err();
    let says = why.as_ref().map(ToString::to_string).unwrap();
    let at = format!("the schema fragment at {}: a string ", name_of(&bad.0));
    assert!(says.starts_with(&at), "{says}");
    assert_eq!(why, Some(Stopped::Fragment(bad.0, Fault::OddString)));
    tree.put((bad.0, vec![1]));
    assert_eq!(Schemas::whole(&tree).err(), Some(Stopped::Record(bad.0)));
    tree.revoke(Prefix::whole(&bad.0));
    assert!(Schemas::whole(&tree).is_ok());

    let mut tree = Flat::default();
    for n in 0..=FRAGMENTS {
        let text = format!("namespace a {{ entity b{n}; }}");
        tree.put(fragment(n, &text));
    }
    let full = NoSchema::Full(aspis_policy_load::schema::AllOf::Fragments);
    assert_eq!(Schemas::whole(&tree).err(), Some(Stopped::Schema(full)));
}

/// A policy that takes `n` of one limit, and little of the others.
fn takes(limit: Full, n: usize) -> String {
    let comment = |sign: &str, n: usize| format!("{PERMIT}//{}", sign.repeat(n));
    let when = |list: String| format!("{} when {{ {list} }};", &PERMIT[..PERMIT.len() - 1]);
    match limit {
        // Signs in a comment count as words, and cost Cedar nothing.
        Full::Words => comment(";", n - 2 - count(PERMIT.as_bytes())),
        Full::Octets => comment("x", n - 2 - PERMIT.len()),
        Full::Patterns => when(format!("\"a\" like \"{}\"", "a".repeat(n))),
        Full::Listed => {
            let list = vec!["principal"; n].join(",");
            when(format!("[{list}].contains(principal)"))
        }
        _ => PERMIT.into(),
    }
}

/// **200 fixed histories of up to 40 puts and removals, near the limits.**
/// After each step the policy service builds the set, and takes the step back
/// if it can't. The policy decision point builds it from the same tree, with
/// its cache of templates in whatever state it is. Both have one set, and it
/// is that of a new process.
#[test]
fn a_history_leaves_no_trace() {
    let limits = [
        (Full::Words, ALL_WORDS, WORDS),
        (Full::Octets, ALL_TEXT, 48_000),
        (Full::Patterns, ALL_PATTERNS, PATTERNS),
        (Full::Listed, ALL_LISTED, LISTED),
        (Full::Policies, 1, 1),
    ];
    let mut rng = Rng(0xc32);
    let (mut accepted, mut refused, mut at_the_edge) = (0, [0; 5], 0);
    for history in 0..200 {
        let which = history % limits.len();
        let (limit, whole, most) = limits[which];
        let mut tree = Flat::default();
        let mut templates = Templates::new();
        // Nearly full from the start. The last limit is that of the number.
        let full = if limit == Full::Policies {
            STATICS
        } else {
            whole / most
        };
        for n in 0..full - 1 {
            tree.put(policy(&format!("p{n}"), &takes(limit, most)));
        }
        let mut last = all(&Statics::whole(&tree).unwrap());
        for _ in 0..=rng.below(40) {
            let before = tree.clone();
            let name = format!("p{}", rng.below(full + full / 2 + 3));
            if rng.below(4) == 0 {
                tree.revoke(Prefix::whole(&Key::policy(&name).path()));
            } else {
                // The markers of a branch go when something is put there.
                let least = most.min(40);
                let n = least + rng.below(most - least + 1);
                let n = if rng.below(2) == 0 { most } else { n };
                let put = policy(&name, &takes(limit, n));
                tree.markers.remove(&Prefix::whole(&put.0));
                tree.put(put);
            }
            // A template now and then, as decisions bring them.
            let n = rng.below(most.min(1_000)) + 40;
            // Its head is a little longer than a static policy's.
            let text = takes(limit, n.min(most.max(40) - 20)).replace(
                "permit (principal, action, resource)",
                "permit (principal in ?principal, action in [], resource == ?resource)",
            );
            let id = rng.next().to_string();
            if templates.load(&id, &text).is_err() {
                templates.clear();
                templates.load(&id, &text).unwrap();
            }

            // The service, before it asks for the change.
            match Statics::whole(&tree) {
                Ok(set) => {
                    last = all(&set);
                    accepted += 1;
                    let of = set.sizes();
                    let near = [of.words, of.octets, of.patterns, of.listed, of.policies][which];
                    let whole = if limit == Full::Policies {
                        STATICS
                    } else {
                        whole
                    };
                    at_the_edge += usize::from(near == whole);
                }
                Err(why) => {
                    let expected = match &why {
                        Stopped::TooMany => limit == Full::Policies,
                        Stopped::Policy(_, Refused::Full(of)) => *of == limit,
                        _ => false,
                    };
                    assert!(expected, "{limit:?}: {why:?}");
                    refused[which] += 1;
                    tree = before;
                }
            }
            // The policy decision point, afterward.
            let theirs = Statics::whole(&tree).unwrap();
            assert_eq!(all(&theirs), last);
        }
        // A new process, whose tree got the records in another order, and a
        // set that is loaded by hand from them.
        let mut again = Flat::default();
        for (path, record) in tree.records.iter().rev() {
            again.put((*path, record.clone()));
        }
        assert_eq!(all(&Statics::whole(&again).unwrap()), last);
        let mut by_hand = Policies::new();
        for (path, record) in &tree.records {
            let Ok(Entry::Policy(p)) = aspis_tree::record::check(path, record) else {
                panic!("a policy")
            };
            by_hand.load(Kind::Policy, &name_of(path), &p.text).unwrap();
        }
        assert_eq!(by_hand.sizes(), Statics::whole(&tree).unwrap().sizes());
    }
    assert!(accepted > 2_000, "{accepted}");
    assert!(at_the_edge > 100, "{at_the_edge}");
    assert!(refused.iter().all(|&n| n > 20), "{refused:?}");
}
