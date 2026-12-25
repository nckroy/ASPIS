// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service with real keys: the genesis key's certificate, the
//! context of each purpose, and four real searches. The keys are the
//! committed test keys, but for those that are searched for here.

mod common;

use std::sync::LazyLock;

use aspis_crypto::composite::{CompositeSignature, CompositeVerifyingKey, PUBLIC_KEY_LEN};
use aspis_crypto::hash::sha512;
use aspis_keys::job::{Found, Job, Outcome};
use aspis_keys::root::MAX_FILE;
use aspis_keys::scheme::{Composite, MAX_CERTIFICATE, Scheme, Statement};
use aspis_keys::service::{Client, Keys, ManageError, Phase, ROOT_PIECE, RootError, Which};
use aspis_keys::succession::CONTEXT;
use aspis_keys::{Asking, PrivateKey, Purpose, Succession, asking};
use aspis_object_id::{ObjectId, authority};
use aspis_time::Date;
use aspis_x509::genesis::verify_genesis;
use aspis_x509::time::life;
use aspis_x509::{Certificate, PathError, RealmDomain, Request, UnixTime, Validity};
use common::model::*;
use common::*;

const NOW: i64 = 1_800_000_000;

/// The test keys that are the realm's for tokens and for sessions here.
const TOKEN: &str = "peer";
const SESSION: &str = "server";

fn found(name: &str) -> Found {
    let key = key(name);
    Found {
        private: PrivateKey::copied(&key.private).unwrap(),
        public: Box::new(key.public.as_slice().try_into().unwrap()),
    }
}

fn public(name: &str) -> CompositeVerifyingKey {
    CompositeVerifyingKey::from_bytes(&key(name).public).unwrap()
}

/// A service that has made an identity, an operational key, and a key for
/// each other purpose.
fn service() -> (World, Keys<World, Composite>, [(Purpose, ObjectId); 6]) {
    let world = World::new(1);
    let own = ["genesis", "node", "rpc-ca", "https-ca", "tree"];
    // For tokens and for sessions, and then the spare.
    let names = own.into_iter().chain([TOKEN, SESSION, "spare"]);
    world.sim().stock = names.map(found).collect();
    let mut keys = world.start_with::<Composite>(true);
    settle(&mut keys);
    let made = Purpose::ALL.map(|purpose| {
        let key = match purpose {
            Purpose::Operational => keys.bind(purpose).unwrap(),
            _ => keys.create(purpose).unwrap(),
        };
        settle(&mut keys);
        (purpose, key)
    });
    (world, keys, made)
}

/// The longest domain name that a realm can have.
fn longest_realm() -> String {
    let realm = [&"a".repeat(63)[..]; 3].join(".") + "." + &"b".repeat(57);
    assert_eq!(realm.len(), 249);
    realm
}

/// A signature by each purpose's key verifies in that purpose's context, and
/// in no other's, nor by another purpose's key. The same holds of the same
/// keys once the service has started again, in this boot and in the next.
#[test]
fn a_signature_is_good_for_one_purpose() {
    let (world, mut keys, made) = service();
    each_does_its_own_work(&mut keys, &made);
    let publics = made.map(|(_, key)| keys.public_key(&key).unwrap().to_vec());
    for is_reboot in [false, true] {
        drop(keys);
        if is_reboot {
            world.reboot();
        }
        world.sim().stock = vec![found("root")];
        keys = world.start_with::<Composite>(is_reboot);
        until(&mut keys, "serving", |k| k.phase() == Phase::Serving);
        for ((purpose, key), public) in made.iter().zip(&publics) {
            assert_eq!(keys.bind(*purpose), Ok(*key), "{purpose:?}");
            assert!(keys.public_key(key).unwrap() == public, "{purpose:?}");
        }
        each_does_its_own_work(&mut keys, &made);
    }
}

/// Each purpose's key signs, and all 36 pairs of a signature and a key are
/// tried.
fn each_does_its_own_work(keys: &mut Keys<World, Composite>, made: &[(Purpose, ObjectId); 6]) {
    let made = *made;
    let message = b"a message";
    let digest = sha512(message);
    for (purpose, key) in made {
        let signature = keys.sign(&key, &digest).unwrap();
        let signature = CompositeSignature::from_bytes(&signature[..]).unwrap();
        for (other, other_key) in made {
            let public = keys.public_key(&other_key).unwrap();
            let public = CompositeVerifyingKey::from_bytes(public).unwrap();
            let right = public.verify(message, other.context(), &signature);
            assert_eq!(right.is_ok(), purpose == other, "{purpose:?} as {other:?}");
        }
        let own = keys.public_key(&key).unwrap();
        let own = CompositeVerifyingKey::from_bytes(own).unwrap();
        for other in Purpose::ALL {
            let same = other.context() == purpose.context();
            let right = own.verify(message, other.context(), &signature);
            assert_eq!(right.is_ok(), same, "{purpose:?} in {other:?}'s context");
        }
    }
}

/// The certificate is one that every node accepts, with the longest realm
/// too, and only for this realm, these days and this key.
#[test]
fn the_genesis_key_certifies_the_operational_key() {
    let (world, mut keys, _) = service();
    let realm = longest_realm();
    let der = keys
        .certify_node(&realm, NOW, None, Which::Operational)
        .unwrap();
    println!("with a realm of 249 octets: {} octets", der.len());
    assert!(der.len() <= MAX_CERTIFICATE);

    let certificate = Certificate::decode(&der).unwrap();
    let domain = RealmDomain::parse(&realm).unwrap();
    let at = |seconds: i64| UnixTime::new(NOW + seconds).unwrap();
    let genesis = public("genesis");
    let verify = |key: &CompositeVerifyingKey, realm: &RealmDomain, now| {
        verify_genesis(&certificate, key, realm, now).map(|s| (s.node(), s.key().to_bytes()))
    };
    let node = keys.status().node.unwrap();
    let right = Ok((node, public("node").to_bytes()));
    for seconds in [-life::BACKDATE, 0, 7 * life::DAY - life::BACKDATE - 1] {
        assert_eq!(verify(&genesis, &domain, at(seconds)), right);
    }
    for seconds in [-life::BACKDATE - 1, 7 * life::DAY - life::BACKDATE] {
        assert_eq!(
            verify(&genesis, &domain, at(seconds)),
            Err(PathError::Dates)
        );
    }
    let other = RealmDomain::parse(REALM).unwrap();
    verify(&genesis, &other, at(0)).unwrap_err();
    verify(&public("spare"), &domain, at(0)).unwrap_err();

    // A repeat is another certificate, with a serial number of its own.
    let again = keys
        .certify_node(&realm, NOW, None, Which::Operational)
        .unwrap();
    let again = Certificate::decode(&again).unwrap();
    assert_ne!(again.serial(), certificate.serial());

    // The realm holds after a start.
    let refused = Err(ManageError::OtherRealm);
    assert_eq!(
        keys.certify_node(REALM, NOW, None, Which::Operational),
        refused
    );
    drop(keys);
    world.reboot();
    world.sim().stock = vec![found("workload")];
    let mut keys = world.start_with::<Composite>(true);
    until(&mut keys, "serving", |k| k.phase() == Phase::Serving);
    assert_eq!(
        keys.certify_node(REALM, NOW, None, Which::Operational),
        refused
    );
    keys.certify_node(&realm, NOW, None, Which::Operational)
        .unwrap();
}

/// A whole change of the operational key with real keys. The request is one
/// that a CA takes, and the earlier key's statement holds under its own
/// context alone.
#[test]
fn a_change_of_keys_with_real_keys() {
    // The six purposes' keys took the stock, but for one more spare.
    let (_, mut keys, made) = service();
    let realm = longest_realm();
    let ca = public("genesis").to_bytes();
    let ca = authority::node(&ca);
    let asked = keys.request(Which::Operational, &ca).unwrap();
    let own = Request::decode(&asked.request).unwrap().verify().unwrap();
    assert_eq!(own.to_bytes(), public("node").to_bytes());
    keys.certify_node(&realm, NOW, None, Which::Operational)
        .unwrap();
    let next = keys.make_next().unwrap();
    let asked = keys.request(Which::Next, &ca).unwrap();
    let request = Request::decode(&asked.request).unwrap();
    println!("a request: {} octets", asked.request.len());
    // It asks for nothing but the key.
    assert!(request.extensions().is_none() && request.subject().is_empty());
    let new = request.verify().unwrap();
    assert_eq!(new.to_bytes(), public("spare").to_bytes());
    // The new key says which CA it is for, under its own context alone.
    let node = keys.status().node.unwrap();
    let said = Asking::new(ca, node, &new.to_bytes()).encode().unwrap();
    let signature = CompositeSignature::from_bytes(&asked.asking[..]).unwrap();
    assert!(new.verify(&said, asking::CONTEXT, &signature).is_ok());
    for context in [&b""[..], CONTEXT] {
        assert!(new.verify(&said, context, &signature).is_err());
    }

    let der = keys.certify_node(&realm, NOW, None, Which::Next).unwrap();
    let certificate = Certificate::decode(&der).unwrap();
    let domain = RealmDomain::parse(&realm).unwrap();
    let now = UnixTime::new(NOW).unwrap();
    let found = verify_genesis(&certificate, &public("genesis"), &domain, now).unwrap();
    assert_eq!(found.key().to_bytes(), new.to_bytes());

    let said = keys.succession().unwrap();
    println!(
        "a statement, a key and a signature: {}, {} and {} octets",
        said.statement.len(),
        said.public_key.len(),
        said.signature.len()
    );
    assert_eq!(said.public_key, key("node").public);
    let node = keys.status().node.unwrap();
    let want = Succession::new(domain, node, node, &new.to_bytes());
    assert_eq!(Succession::decode(&said.statement), Some(want));
    let signature = CompositeSignature::from_bytes(&said.signature).unwrap();
    let holds = |by: &str, statement: &[u8], context: &[u8]| {
        let by = public(by);
        by.verify(statement, context, &signature).is_ok()
    };
    assert!(holds("node", &said.statement, CONTEXT));
    for context in [&b""[..], b"aspis.succession/2", Purpose::Tree.context()] {
        assert!(!holds("node", &said.statement, context));
    }
    assert!(!holds("spare", &said.statement, CONTEXT));
    let mut other = said.statement.clone();
    *other.last_mut().unwrap() ^= 1;
    assert!(!holds("node", &other, CONTEXT));

    // A message that the operational key signs for anybody else never holds
    // as a statement.
    let old = made[0].1;
    let signature = keys.sign(&old, &sha512(&said.statement)).unwrap();
    let signature = CompositeSignature::from_bytes(&signature[..]).unwrap();
    let node = public("node");
    assert!(node.verify(&said.statement, b"", &signature).is_ok());
    assert!(node.verify(&said.statement, CONTEXT, &signature).is_err());

    keys.switch_key(&next).unwrap();
    assert_eq!(keys.bind(Purpose::Operational), Ok(next));
    let signature = keys.sign(&next, &DIGEST).unwrap();
    let signature = CompositeSignature::from_bytes(&signature[..]).unwrap();
    assert!(new.verify_prehashed(&DIGEST, b"", &signature).is_ok());
}

/// The key service, the certificate library and the time service take the
/// same numbers of seconds for a date, and no others.
#[test]
fn one_number_of_seconds_is_one_date_to_all() {
    let last = UnixTime::MAX.seconds();
    assert_eq!((Date::MIN.seconds(), Date::MAX.seconds()), (0, last));
    let (_, mut keys, _) = service();
    for (seconds, is_date, is_certified) in [
        (i64::MIN, false, false),
        (-1, false, false),
        // The certificate would begin before 1970, or end after 9999.
        (0, true, false),
        (life::BACKDATE - 1, true, false),
        (life::BACKDATE, true, true),
        (NOW, true, true),
        (last - 7 * life::DAY + life::BACKDATE + 1, true, true),
        (last - 7 * life::DAY + life::BACKDATE + 2, true, false),
        (last, true, false),
        (last + 1, false, false),
        (i64::MAX, false, false),
    ] {
        let clock = Date::new(seconds, 0).map(|d| d.seconds());
        let library = UnixTime::new(seconds).map(|t| t.seconds());
        assert_eq!(clock.ok(), is_date.then_some(seconds));
        assert_eq!(library.ok(), is_date.then_some(seconds));
        let certificate = keys
            .certify_node(REALM, seconds, None, Which::Operational)
            .map(|_| ());
        let want = is_certified.then_some(()).ok_or(ManageError::BadDate);
        assert_eq!(certificate, want, "{seconds}");
    }
}

/// The date that the time service gives is the one in the founding node's
/// certificate, and the one at which the validator takes it. Each period is
/// also written by hand, as DER writes it: with two digits of the year up
/// to 2049, and with four from 2050 (RFC 5280, section 4.1.2.5).
#[test]
fn a_founding_certificate_has_the_clocks_dates() {
    let (_, mut keys, _) = service();
    let realm = RealmDomain::parse(REALM).unwrap();
    let genesis = public("genesis");
    for (seconds, from, to) in [
        (60, "700101000000Z", "700107235959Z"),
        (NOW, "270115075900Z", "270122075859Z"),
        // Both forms in one certificate.
        (2_524_608_000, "491231235900Z", "20500107235859Z"),
        (2_524_608_059, "491231235959Z", "20500107235958Z"),
        (2_524_608_060, "20500101000000Z", "20500107235959Z"),
        // More seconds than 32 bits hold.
        (4_294_967_355, "21060207062815Z", "21060214062814Z"),
        (253_401_696_060, "99991225000000Z", "99991231235959Z"),
    ] {
        // A certificate has whole seconds.
        let now = Date::new(seconds, 999_999_999).unwrap();
        let der = keys
            .certify_node(REALM, now.seconds(), None, Which::Operational)
            .unwrap();
        let time = |text: &str| {
            let tag = if text.len() == 13 { 0x17 } else { 0x18 };
            [&[tag, text.len() as u8], text.as_bytes()].concat()
        };
        let period = [time(from), time(to)].concat();
        let period = [&[0x30, period.len() as u8], &period[..]].concat();
        assert!(der.windows(period.len()).any(|w| w == period), "{seconds}");

        let certificate = Certificate::decode(&der).unwrap();
        let first = seconds - life::BACKDATE;
        let last = first + 7 * life::DAY - 1;
        let validity = certificate.validity();
        assert_eq!(validity.not_before().seconds(), first);
        assert_eq!(validity.not_after().seconds(), last);
        for (seconds, nanos, taken) in [
            (first - 1, 999_999_999, false),
            (first, 0, true),
            (seconds, 999_999_999, true),
            (last, 999_999_999, true),
            (last + 1, 0, false),
        ] {
            // The seconds before 1970 and after 9999 are no dates.
            let Ok(now) = Date::new(seconds, nanos) else {
                assert!(!taken && UnixTime::new(seconds).is_err());
                continue;
            };
            let now = UnixTime::new(now.seconds()).unwrap();
            let got = verify_genesis(&certificate, &genesis, &realm, now).map(|_| ());
            let want = taken.then_some(()).ok_or(PathError::Dates);
            assert_eq!(got, want, "{seconds}");
        }
    }
}

/// A genesis key never certifies itself.
#[test]
fn the_genesis_key_is_not_its_own_operational_key() {
    let genesis = key("genesis");
    let open = genesis.open();
    let realm = RealmDomain::parse(REALM).unwrap();
    let at = UnixTime::new(NOW).unwrap();
    let certify = |key: &[u8], serial: &[u8; 16], random: &[u8; 112]| {
        let statement = Statement {
            realm: &realm,
            key,
            at,
            validity: Validity::issued(at, life::NODE).unwrap(),
            serial,
        };
        Composite::certify(&open, &statement, random)
    };
    assert!(certify(&key("node").public, &[1; 16], &[1; 112]).is_some());
    assert!(certify(&genesis.public, &[1; 16], &[1; 112]).is_none());
    // Octets that nobody filled.
    assert!(certify(&key("node").public, &[0; 16], &[1; 112]).is_none());
    assert!(certify(&key("node").public, &[1; 16], &[0; 112]).is_none());
}

/// Octets that nobody filled make no signature.
#[test]
fn a_signature_refuses_zeros() {
    let open = key("node").open();
    for part in [0..32, 32..64, 64..112] {
        let mut random = [1; 112];
        random[part].fill(0);
        assert!(Composite::sign(&open, &DIGEST, b"", &random).is_none());
    }
    assert!(Composite::sign(&open, &DIGEST, b"", &[1; 112]).is_some());
    let half = PrivateKey::copied(&key("node").private).unwrap();
    assert!(Composite::open(&half, &key("tree").public).is_none());
}

/// What the four searches of this file find.
static SEARCHED: LazyLock<Vec<(Vec<u8>, [u8; PUBLIC_KEY_LEN])>> = LazyLock::new(|| {
    (1..=4u8)
        .map(|n| {
            let job = Job::new();
            assert!(!job.run(), "nobody asked");
            assert!(job.ask(&std::array::from_fn(|i| n.wrapping_mul(31) ^ i as u8)));
            assert!(job.run());
            assert!(!job.run(), "it was asked once");
            let Outcome::Found(found) = job.take() else {
                panic!("seed {n} finds nothing");
            };
            (found.private.octets().to_vec(), *found.public)
        })
        .collect()
});

/// Four real searches, and a service that lives on what they find.
#[test]
fn real_searches() {
    let world = World::new(2);
    let again = |(private, public): &(Vec<u8>, [u8; PUBLIC_KEY_LEN])| Found {
        private: PrivateKey::copied(private).unwrap(),
        public: Box::new(*public),
    };
    world.sim().stock = SEARCHED.iter().map(again).collect();
    let mut keys = world.start_with::<Composite>(true);
    settle(&mut keys);
    let tree = keys.create(Purpose::Tree).unwrap();
    settle(&mut keys);
    assert_eq!(world.see().searches, 4);
    keys.sign(&tree, &DIGEST).unwrap();
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    // Four keys, each of them another.
    for (n, a) in SEARCHED.iter().enumerate() {
        assert!(
            SEARCHED
                .iter()
                .skip(n + 1)
                .all(|b| a.0 != b.0 && a.1 != b.1)
        );
    }
}

/// A root key with real keys: it is made, saved, checked and erased, and what
/// comes back from the file signs for the same public key, in the context of
/// certificates. It is the committed test key `root`.
#[test]
fn a_root_key_signs_before_and_after_it_was_saved() {
    let world = World::new(3);
    world.sim().stock = ["genesis", "node", "root", "spare"].map(found).into();
    let mut keys = world.start_with::<Composite>(true);
    settle(&mut keys);
    let us = Client(1);
    let made = keys.make_root(us, about_root()).unwrap();
    let (public, emergency) = (made.public_key.to_vec(), *made.emergency);
    assert!(public == key("root").public);
    let public = CompositeVerifyingKey::from_bytes(&public).unwrap();
    let message = b"a certificate";
    let digest = sha512(message);
    let verifies = |signature: &[u8]| {
        let signature = CompositeSignature::from_bytes(signature).unwrap();
        let other = public.verify(message, Purpose::Tree.context(), &signature);
        assert!(other.is_err(), "in another context");
        public.verify(message, b"", &signature).is_ok()
    };
    assert!(verifies(&keys.sign_with_root(us, &digest).unwrap()[..]));

    keys.seal_root(us).unwrap();
    let file = keys.sealed_root(us).unwrap().to_vec();
    let recovery = *keys.root_recovery(us).unwrap();
    println!("the file is {} octets", file.len());
    assert!(file.len() <= MAX_FILE);
    let fill = |keys: &mut Keys<World, Composite>| {
        for (n, piece) in file.chunks(ROOT_PIECE).enumerate() {
            let at = (n * ROOT_PIECE) as u16;
            keys.fill_root(us, at, piece).unwrap();
        }
    };
    let length = file.len() as u16;
    fill(&mut keys);
    keys.check_root(us, length, &recovery).unwrap();
    let shown = format!("{keys:?} {keys:#?} {:?}", keys.status());
    keys.end_root(us).unwrap();
    let gone = keys.sign_with_root(us, &digest);
    assert_eq!(gone, Err(RootError::NoRoot));

    fill(&mut keys);
    let opened = keys.open_root(us, length, &recovery).unwrap();
    assert!(opened.public_key == key("root").public);
    assert_eq!(*opened.emergency, emergency);
    assert!(verifies(&keys.sign_with_root(us, &digest).unwrap()[..]));
    keys.end_root(us).unwrap();
    assert!(!shows(&shown, &[&key("root").private, &recovery]));
}

/// Nothing that the service says of itself, to a client, to the log or to a
/// debugger, has an octet of a key in it.
#[test]
fn the_service_shows_no_secret() {
    let (world, mut keys, made) = service();
    let mut texts = vec![format!("{keys:?} {keys:#?}")];
    let mut say = |text: String| texts.push(text);
    say(format!("{:?} {:?}", keys.status(), keys.list()));
    for (purpose, key) in made {
        say(format!("{:?} {:?}", keys.bind(purpose), keys.info(&key)));
        say(format!("{:?}", keys.create(purpose)));
    }
    say(format!("{:?}", keys.world().job()));
    // The machine changes in the middle, and every answer after that.
    let row = made[3].1;
    world.sim().resume();
    say(format!("{:?}", keys.sign(&row, &DIGEST).unwrap_err()));
    world.sim().become_a_copy();
    say(format!("{:?}", keys.sign(&row, &DIGEST).unwrap_err()));
    say(format!("{:?} {keys:?}", keys.destroy(&row)));
    until(&mut keys, "the end", |k| k.wants_reboot());
    say(format!(
        "{:?} {keys:?} {:?}",
        keys.status(),
        world.see().notes
    ));
    say(format!(
        "{:?} {:?}",
        found("node"),
        Outcome::Found(found("node"))
    ));

    let slot = world.see().disk.slot[0].clone();
    let names = ["genesis", "node", "tree", "rpc-ca", "https-ca", "spare"];
    let names = names.into_iter().chain([TOKEN, SESSION]);
    let mut secrets: Vec<Vec<u8>> = names.map(|name| key(name).private.clone()).collect();
    assert_eq!(secrets.len(), 8);
    secrets.extend((0..6).map(|row| wrapping_key_in(&slot, row).unwrap().to_vec()));
    let secrets: Vec<&[u8]> = secrets.iter().map(|s| &s[..]).collect();
    // The search finds one that is printed.
    assert!(shows(&format!("{:?}", &secrets[1][100..120]), &secrets));
    assert!(shows(&to_hex(secrets[9]), &secrets));
    for text in &texts {
        assert!(!shows(text, &secrets), "a secret is shown: {text}");
    }
}
