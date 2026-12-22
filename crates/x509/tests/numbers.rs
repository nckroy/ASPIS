// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Serial numbers, times, enterprise numbers and policy numbers (ADR 0083,
//! rules 4, 8 and 9).

use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_x509::oid::Oid;
use aspis_x509::time::life;
use aspis_x509::{
    EnterpriseNumber, NumberError, RealmPolicy, Serial, SerialNumber, UnixTime, Validity, testing,
};

fn oid(text: &str) -> Oid {
    Oid::new(text).unwrap()
}

fn time(seconds: i64) -> UnixTime {
    UnixTime::new(seconds).unwrap()
}

#[test]
fn serials_are_positive_and_16_octets() {
    for first in 0..=0xff {
        let mut random = [0xa5; 16];
        random[0] = first;
        let serial = Serial::from_random(&random).unwrap();
        // The top bits are 01, and the other 126 are the caller's.
        assert_eq!(serial.octets()[0] >> 6, 0b01);
        assert_eq!(serial.octets()[0] & 0x3f, first & 0x3f);
        assert_eq!(serial.octets()[1..], random[1..]);
        assert_eq!(SerialNumber::from(serial).as_octets(), serial.octets());
    }
    assert_eq!(Serial::from_random(&[0; 16]), Err(NumberError::Randomness));
    // One bit is enough to tell a read from no read.
    let mut random = [0; 16];
    random[15] = 1;
    assert!(Serial::from_random(&random).is_ok());
}

#[test]
fn serial_numbers_are_in_the_order_of_their_values() {
    let numbers: Vec<_> = [0x01u8, 0x02, 0x3f]
        .into_iter()
        .map(|last| {
            let mut random = [0; 16];
            random[15] = last;
            SerialNumber::from(Serial::from_random(&random).unwrap())
        })
        .collect();
    assert!(numbers.is_sorted_by(|a, b| a < b));
    assert_eq!(numbers[0].to_string(), format!("40{:030x}", 1));
}

#[test]
fn times_stay_in_range() {
    assert_eq!(UnixTime::new(-1), Err(NumberError::Time));
    assert_eq!(UnixTime::new(253_402_300_800), Err(NumberError::Time));
    assert_eq!(time(253_402_300_799), UnixTime::MAX);
    assert_eq!(time(5).plus(-5), Ok(time(0)));
    assert_eq!(time(5).plus(-6), Err(NumberError::Time));
    assert_eq!(time(5).plus(i64::MAX), Err(NumberError::Time));
    assert_eq!(time(0).plus(i64::MIN), Err(NumberError::Time));
    assert_eq!(UnixTime::MAX.plus(1), Err(NumberError::Time));
}

#[test]
fn both_ends_of_a_validity_count() {
    let validity = Validity::new(time(10), time(12)).unwrap();
    let inside: Vec<_> = (8..15).filter(|&t| validity.contains(time(t))).collect();
    assert_eq!(inside, [10, 11, 12]);
    assert_eq!(validity.seconds(), 3);
    assert_eq!(Validity::new(time(12), time(11)), None);
    assert_eq!(
        Validity::new(time(0), UnixTime::MAX).unwrap().seconds(),
        253_402_300_800
    );
}

#[test]
fn lifetimes() {
    assert_eq!(life::ROOT, 631_152_000);
    assert_eq!(life::CA, 94_694_400);
    assert_eq!(life::NODE, 604_800);
    assert_eq!(life::WORKLOAD, 86_400);
}

#[test]
fn enterprise_numbers() {
    assert_eq!(EnterpriseNumber::new(0), Err(NumberError::Reserved));
    assert_eq!(EnterpriseNumber::new(32473), Err(NumberError::Example));
    assert_eq!(EnterpriseNumber::new(1).unwrap().get(), 1);
    assert_eq!(EnterpriseNumber::new(u32::MAX).unwrap().get(), u32::MAX);
    // Tests get the number for documentation another way.
    let example = EnterpriseNumber::example();
    assert_eq!(example.get(), 32473);
    assert_eq!(
        example.tree_signing_purpose(),
        Ok(oid("1.3.6.1.4.1.32473.2.1"))
    );
}

/// A realm's ID, with this sequence number.
fn realm(class: Class) -> ObjectId {
    let authority = testing::realm_id().authority();
    let random = Random::from_octets([0; 5]);
    ObjectId::from_parts(authority, 1 << 16, 1, class, random)
}

/// The arcs were computed apart from this crate, with Python's hashlib.
#[test]
fn a_realms_policies_come_from_its_id() {
    let policy = testing::realm_policy().unwrap();
    let base = "1.3.6.1.4.1.32473.1.202907899.202162413.130874423.203075899.68738828";
    assert_eq!(*policy.nodes(), oid(&format!("{base}.1")));
    assert_eq!(*policy.servers(), oid(&format!("{base}.2")));

    let policy = RealmPolicy::derive(EnterpriseNumber::new(1).unwrap(), &realm(Class::REALM));
    let base = "1.3.6.1.4.1.1.1.109487931.209303110.253660219.19903408.237312685";
    assert_eq!(*policy.unwrap().nodes(), oid(&format!("{base}.1")));

    for class in [Class::NODE, Class::PRINCIPAL] {
        assert_eq!(
            RealmPolicy::derive(EnterpriseNumber::example(), &realm(class)),
            Err(NumberError::NotRealm)
        );
    }
}

#[test]
fn a_policy_is_never_too_long() {
    let widest = EnterpriseNumber::new(u32::MAX).unwrap();
    let mut longest = 0;
    for n in 0..500u64 {
        let id = ObjectId::from_parts(
            Uuid::v8_from_hash(&[7; 16]),
            (1 << 16) + n,
            1,
            Class::REALM,
            Random::from_octets([0; 5]),
        );
        let policy = RealmPolicy::derive(widest, &id).unwrap();
        assert_ne!(policy.nodes(), policy.servers());
        assert_eq!(policy.nodes().arcs().count(), 14);
        longest = longest.max(policy.servers().as_bytes().len());
    }
    assert_eq!(longest, RealmPolicy::MAX_LEN);
}

#[test]
fn a_realm_may_bring_its_own_arc() {
    let policy = RealmPolicy::from_base(&oid("1.3.6.1.4.1.99999.5")).unwrap();
    assert_eq!(*policy.nodes(), oid("1.3.6.1.4.1.99999.5.1"));
    assert_eq!(*policy.servers(), oid("1.3.6.1.4.1.99999.5.2"));
    assert!(RealmPolicy::from_base(&oid("1.2.3")).is_ok());

    // The number for documentation, at any depth. The arcs are compared as
    // numbers, so a longer one that starts alike is another's.
    for text in ["1.3.6.1.4.1.32473", "1.3.6.1.4.1.32473.1.2"] {
        assert_eq!(
            RealmPolicy::from_base(&oid(text)),
            Err(NumberError::Example)
        );
    }
    for text in ["1.3.6.1.4.1.324730", "1.3.6.1.4.2.32473", "1.3.6.1.4.1"] {
        assert!(RealmPolicy::from_base(&oid(text)).is_ok(), "{text}");
    }

    for text in ["1.2", "2.5.29.32.0", "2.5.29.32.0.1"] {
        assert_eq!(
            RealmPolicy::from_base(&oid(text)),
            Err(NumberError::PolicyArc),
            "{text}"
        );
    }
    // One octet for 1.2, then one for each arc.
    let base = |arcs: usize| oid(&format!("1.2{}", ".3".repeat(arcs)));
    assert!(RealmPolicy::from_base(&base(30)).is_ok());
    assert_eq!(
        RealmPolicy::from_base(&base(31)),
        Err(NumberError::PolicyArc)
    );
}
