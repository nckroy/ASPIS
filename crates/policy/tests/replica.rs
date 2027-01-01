// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A real copy of the authorization tree, which a replica read from the model
//! of a service and checked: the same questions as of the tests' own tree.

#[path = "../../tree-replica/tests/common/mod.rs"]
mod common;

use std::ops::ControlFlow;

use aspis_object_id::{ObjectId, well_known};
use aspis_policy::{
    After, Change, Denial, No, People, Records,
    administrators::group,
    grants::{Asked, count, counting},
    keeps_an_administrator,
    records::Place,
    shipped::{ADMINISTRATORS_CHANGE, Names, SHIPPED},
};
use aspis_tree::{
    Key, Path, Prefix,
    record::{Entry, PrincipalKind, PrincipalRecord, PrincipalState, StaticPolicy, encode},
};
use aspis_tree_replica::{Pins, Replica, Roots, Seen, tree::Held};
use aspis_x509::EnterpriseNumber;
use common::{
    BOUNDS, at,
    authz::{
        check::Plain,
        papers::*,
        records::{self as r, *},
    },
    model::Model,
    papers::Papers,
    settle,
};
use idl_rt::view::{Seq, Unknown};

const VIEW: &str = "org.example.photos/1.view";

fn administrators() -> ObjectId {
    id(0x30_0000, aspis_object_id::Class::GROUP)
}

/// What the shipped policies name here.
fn names() -> Names {
    let administrators = administrators();
    Names {
        administrators,
        root_directory: well_known::root_directory(administrators.authority()).unwrap(),
    }
}

fn group_record(of: ObjectId) -> (Path, Vec<u8>) {
    let record = Entry::Group(aspis_tree::record::GroupRecord {
        group: of.octets(),
        name: "administrators".into(),
        groups: Seq::default(),
        unknown_: Unknown::default(),
    });
    (Key::Principal(of).path(), encode(&record).unwrap())
}

fn member(n: u64) -> (Path, Vec<u8>) {
    let groups = [administrators().octets()];
    let record = Entry::Principal(PrincipalRecord {
        principal: person(n).octets(),
        kind: PrincipalKind::PERSON,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(&groups),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    });
    (person_path(n), encode(&record).unwrap())
}

/// Everything that a walk gives, as the service's tests hold a tree.
fn plain(records: &dyn Records) -> Plain {
    let mut out = Plain::default();
    let everything = Prefix::from_octets(0, [0; 33]).unwrap();
    let each: aspis_policy::records::Each<'_, '_> = &mut |place| {
        match place {
            Place::Record { path, octets } => {
                assert_eq!(records.get(&path), Ok(Held::Record(octets)));
                out.records.insert(path, octets.to_vec());
            }
            Place::Marker { prefix, epoch } => {
                let held = records.get(prefix.first());
                assert_eq!(held, Ok(Held::Revoked { prefix, epoch }));
                out.markers.insert(prefix, epoch);
            }
        }
        ControlFlow::Continue(())
    };
    records.walk(everything, None, each).unwrap();
    out
}

#[test]
fn a_replicas_tree_answers_too() {
    let model = Model::new(Papers::first());
    let text = ADMINISTRATORS_CHANGE.text(&names());
    let change = Entry::Policy(StaticPolicy {
        name: ADMINISTRATORS_CHANGE.name.into(),
        text: (&*text).into(),
        unknown_: Unknown::default(),
    });
    let change = (
        Key::policy(ADMINISTRATORS_CHANGE.name).path(),
        encode(&change).unwrap(),
    );
    // Person 1 shares a photo with person 2, who passes it on to person 3.
    let place = r::Place(1, 1, 0, 0);
    let mut first = GrantAt::new(object(1), place, 2, 1);
    let mut second = GrantAt::new(object(1), r::Place(1, 1, 1, 0), 2, 0);
    (first.grantee, second.grantee) = (person(2), person(3));
    let mut set = vec![
        Ask::put(change.0, change.1, None),
        Head::new(object(1), 1, 1).put(None),
        first.put(None),
        second.put(None),
        Ask::put(person_path(3), person_record(3, true), None),
    ];
    for (path, record) in [group_record(administrators()), member(1), member(2)] {
        set.push(Ask::put(path, record, None));
    }
    model.at().make(&Asks::new(set));
    model
        .at()
        .make(&Asks::new([Ask::Revoke(person_path(2).octets().to_vec())]));

    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    let mut replica = Replica::new(
        Roots::new(model.clone(), number, &pins, 1).unwrap(),
        BOUNDS,
        1,
    );
    settle(&mut replica, at(5));
    let tree = replica.decide_on(at(5)).unwrap();
    assert_eq!(plain(tree), *model.at().plain());

    // Person 3's grant stays, though person 2, who passed it on, is gone.
    let mut people = People::new(tree);
    let who = people.subject(&person(3), VIEW).unwrap().clone();
    let gone = people.subject(&person(2), VIEW).map(|_| ());
    assert_eq!(gone, Err(No::Denied(Denial::Revoked)));
    let mut asked = Asked {
        object: &object(1),
        who: &who,
        names: &[VIEW],
        now: None,
    };
    let found = counting(tree, &asked, &mut |_, _| Ok(false)).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].path, found[0].above[0]),
        (second.path(), first.path())
    );
    asked.names = &["org.example.photos/1.delete"];
    let none = counting(tree, &asked, &mut |_, _| Ok(false)).unwrap();
    assert!(none.is_empty());
    let counts = count(tree, &object(1), 1.try_into().unwrap()).unwrap();
    assert_eq!(
        (counts.all, counts.passed_on, counts.beneath_one),
        (2, 1, 1)
    );

    // Who the administrators are, and that one is left.
    assert_eq!(group(tree), Ok(administrators()));
    assert_eq!(keeps_an_administrator(tree, &[]), Ok(true));
    let last = [Change::Revoke {
        prefix: Prefix::whole(&person_path(1)),
    }];
    assert_eq!(keeps_an_administrator(tree, &last), Ok(false));

    // The tree with the change over it is the tree that the service has next.
    let next = tree.epoch() + 1;
    let after = After::new(tree, next, &last).unwrap();
    let revoked = plain(&after);
    model
        .at()
        .make(&Asks::new([Ask::Revoke(person_path(1).octets().to_vec())]));
    assert_eq!(revoked, *model.at().plain());
}

/// The files are read where the ceremony keeps them, so a text exists once.
#[test]
fn the_shipped_texts_are_the_ceremonys() {
    let files = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ceremony/policies");
    for shipped in SHIPPED {
        let file = std::fs::read_to_string(files.join(format!("{}.cedar", shipped.name))).unwrap();
        let names = names();
        let text = file
            .replace("{{administrators}}", &names.administrators.to_string())
            .replace("{{root_directory}}", &names.root_directory.to_string());
        assert_eq!(shipped.text(&names), text);
    }
}
