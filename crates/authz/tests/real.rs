// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service with real composite signatures. The other tests have a
//! stand-in, since 500 lives make about 37,000 signatures of 10 ms each.

mod common;

use aspis_authz::{Composite, service::Phase};
use aspis_tree::root::SignedRoot;
use common::{lives::lives, model::*, papers::*, records::*, runs};

#[test]
fn a_few_lives_with_real_signatures() {
    lives::<Composite>(runs(24), real);
}

#[test]
fn the_newest_root_is_one_that_everybody_can_check() {
    let mut life = Life::<Composite>::founded(1, real(TREE));
    let person = Ask::put(person_path(1), person_record(1, true), None);
    life.make(&REGISTRY, &Asks::new([person]));
    let newest = life.service.newest(&NETWORK).unwrap();
    assert!(newest.current);
    let root = SignedRoot::decode(newest.root.unwrap()).unwrap();
    let verified = root.verify(&realm(), &life.key(1)).unwrap();
    assert_eq!(verified.body().epoch().get(), 2);
    assert_eq!(newest.crl_number, 1);
}

/// The key service's own check may fail, or it may have another key: a
/// signature that isn't right is never given to anybody.
#[test]
fn a_signature_of_another_key_isnt_published() {
    let mut life = Life::<Composite>::founded(1, real(TREE));
    // The other key's, over the right digest and under the right context.
    life.machine.sim().signer = real(NOBODYS);
    let person = Ask::put(person_path(1), person_record(1, true), None);
    let set = Asks::new([person]);
    let done = life.turn(|s| set.submit(s, &REGISTRY)).well();
    assert_eq!(done, Err(aspis_authz::SetError::Unsigned(2)));
    assert!(life.settle(&set));
    let newest = life.service.newest(&NETWORK).unwrap();
    let root = SignedRoot::decode(newest.root.unwrap()).unwrap();
    assert_eq!((root.body().epoch().get(), newest.current), (1, false));
    assert_eq!(life.service.phase(), Phase::Unsigned);
    life.machine.sim().signer = real(TREE);
    life.recover();
    assert!(life.service.newest(&NETWORK).unwrap().current);
}
