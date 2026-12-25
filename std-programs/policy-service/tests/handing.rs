// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a set is handed in, when answers get lost, others come first or there
//! is no room. **Whatever happens, no set is stored twice,** and no caller
//! hears that a change was made which wasn't, or the other way around.

mod common;

use std::time::Duration;

use aspis_interfaces::aspis::{
    authz::v1::{
        errors::{Error, detail},
        types as theirs,
    },
    policy::v1::types::{Lockout, WaitsFor},
};
use aspis_object_id::ObjectId;
use aspis_policy_service::{
    Service,
    outside::{Change, Date, LINE, NotMade},
    refusal::Refusal,
    service::{BEHIND, SOON, TRIES},
};
use aspis_tree::Key;
use common::*;

fn dave() -> Do {
    Give::to(person(DAVE)).grant()
}

/// Another writer's change that has nothing to do with this one.
fn elsewhere(n: u64) -> Fate {
    let (path, record) = realm::active(person(1_000 + n), &[]);
    let was = None;
    Fate::Second(vec![Change::Put { path, record, was }])
}

/// Every set names the epoch after the one it was checked against, and nobody
/// has to leave that out.
#[track_caller]
fn well_formed(s: &Service<Model>) {
    let model = s.outside();
    for set in &model.sent {
        assert!(set.next >= 2 && set.next <= model.epoch + 1);
    }
    for pair in model.stored.windows(2) {
        assert!(pair[0].next < pair[1].next, "a set was stored twice");
    }
}

fn is_there(s: &Service<Model>, n: u32) -> bool {
    let path = At(1, n, 0, 0).path(&object(1));
    s.outside().there.records.contains_key(&path)
}

/// Another set first, once, twice and three times: the change is checked again
/// and made. A fourth time, the caller is told to come again.
#[test]
fn others_come_first() {
    assert_eq!(TRIES, 4, "ADR 0092, rule 8 says how often");
    for others in 0..=TRIES {
        let mut s = service();
        s.outside_mut().fates = (0..others as u64).map(elsewhere).collect();
        let made = dave().make(&mut s);
        well_formed(&s);
        assert_eq!(s.outside().sent.len(), (others + 1).min(TRIES));
        if others < TRIES {
            assert_eq!(made, Ok(2 + others as u64));
            assert!(is_there(&s, 1));
            continue;
        }
        let stop = made.unwrap_err();
        assert_eq!(stop.why, Refusal::NotNow(WaitsFor::OTHERS));
        assert_eq!(stop.retry_after, Some(SOON));
        assert!(!is_there(&s, 1));
        assert!(s.outside().stored.is_empty());
        // And then it goes through.
        assert_eq!(dave().make(&mut s), Ok(s.outside().epoch));
    }
}

/// **What came first is looked at.** Here another writer granted on the same
/// object, revoked the grantee, or took the last administrator away between
/// the check and the write.
#[test]
fn a_second_look_sees_what_came_first() {
    let mut s = service();
    let mut other = service();
    give(&mut other, &Give::to(person(ALICE)));
    let first = other.outside().stored[0].changes().to_vec();
    s.outside_mut().fates = [Fate::Second(first)].into();
    assert_eq!(dave().make(&mut s), Ok(3));
    assert!(is_there(&s, 1) && is_there(&s, 2));

    let mut s = service();
    let gone = |who: ObjectId| {
        let prefix = aspis_tree::Prefix::whole(&Key::Principal(who).path());
        Fate::Second(vec![Change::Revoke { prefix }])
    };
    s.outside_mut().fates = [gone(person(DAVE))].into();
    let why = dave().make(&mut s).unwrap_err().why;
    assert!(matches!(why, Refusal::Unusable { .. }), "{why:?}");
    assert!(s.outside().stored.is_empty());

    // Only Bob would be left, and he is revoked meanwhile.
    let mut s = service();
    s.outside_mut().revoke_id(person(ALICE));
    let text = "permit (principal, action, resource is org::example::box) \
                when { principal in aspis::group::\"g\" };";
    let change = put_policy(
        "p",
        &text.replace("principal,", "principal in aspis::group::\"h\","),
    );
    s.outside_mut().fates = [gone(person(BOB))].into();
    let why = change.make(&mut s).unwrap_err().why;
    let (how, add) = (Lockout::NOBODY, None);
    assert_eq!(why, Refusal::LocksOut { how, add });
    assert!(s.outside().stored.is_empty());
}

/// The race of the plan: the last other administrator is always the one who
/// goes, and four tries later the caller hears that others are in the way.
#[test]
fn a_race_for_the_last_administrator_ends() {
    let mut s = service();
    // Each time one more administrator is there and goes again.
    for n in 0..TRIES as u64 {
        let who = person(2_000 + n);
        s.outside_mut().put(realm::active(who, &[group(ADMINS)]));
        let prefix = aspis_tree::Prefix::whole(&Key::Principal(who).path());
        let fate = Fate::Second(vec![Change::Revoke { prefix }]);
        s.outside_mut().fates.push_back(fate);
    }
    let change = put_policy(
        "p",
        "permit (principal in aspis::group::\"h\", action, resource is org::example::box);",
    );
    let stop = change.make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::OTHERS));
    assert_eq!(s.outside().sent.len(), TRIES);
    assert!(s.outside().stored.is_empty());
}

/// The tree doesn't come to where the others are, so there is nothing to
/// check against.
#[test]
fn no_newer_tree_no_second_try() {
    let mut s = service();
    s.outside_mut().fates = [elsewhere(0)].into();
    s.outside_mut().stuck = Some(1);
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::OTHERS));
    assert_eq!(s.outside().sent.len(), 1);
}

/// It is stored, and only the signature is still to come. It is never sent
/// again, and the next call sees it.
#[test]
fn a_set_that_waits_for_its_signature() {
    let mut s = service();
    s.outside_mut().fates = [Fate::Unsigned].into();
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::Unsigned { epoch: 2 });
    assert_eq!((s.outside().sent.len(), s.outside().stored.len()), (1, 1));

    // Until the tree has it, nothing is checked against the one before.
    s.outside_mut().stuck = Some(1);
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::AUTHORIZATION));
    assert!(stop.retry_after.is_some());
    assert_eq!(s.outside().sent.len(), 1);
    s.outside_mut().stuck = None;
    assert_eq!(dave().make(&mut s), Ok(3));
    assert!(is_there(&s, 1) && is_there(&s, 2));
    well_formed(&s);
}

/// After its own set, too, the tree has to come up to it first. But not for
/// ever: its next set has the epoch in it, which protects it.
#[test]
fn a_tree_that_stays_behind() {
    let mut s = service();
    assert_eq!(dave().make(&mut s), Ok(2));
    s.outside_mut().stuck = Some(1);
    let wait = Refusal::NotNow(WaitsFor::AUTHORIZATION);
    assert_eq!(dave().make(&mut s).unwrap_err().why, wait);
    s.outside_mut().now = BEHIND - Duration::from_nanos(1);
    assert_eq!(dave().make(&mut s).unwrap_err().why, wait);
    s.outside_mut().now = BEHIND;
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::OTHERS));
    assert_eq!(s.outside().stored.len(), 1);
    s.outside_mut().stuck = None;
    assert_eq!(dave().make(&mut s), Ok(3));
    well_formed(&s);
}

/// The answer was lost. The tree says whether the set is in it.
#[test]
fn a_lost_answer_is_looked_up() {
    let mut s = service();
    s.outside_mut().fates = [Fate::Lost { stored: true }].into();
    assert_eq!(dave().make(&mut s), Ok(2));
    assert_eq!((s.outside().sent.len(), s.outside().stored.len()), (1, 1));
    assert!(is_there(&s, 1) && !is_there(&s, 2));

    // For every sort of change, since each is looked up in its own way.
    let mut s = service();
    let path = give(&mut s, &Give::to(person(DAVE)));
    put_policy(
        "ours",
        "permit (principal in aspis::group::\"h\", action, resource is org::example::box);",
    )
    .make(&mut s)
    .unwrap();
    let all = [
        revoke(&[path]),
        start_over(object(1)),
        remove_policy(&s, "ours", false),
        remove_template(&shaker().2),
    ];
    for change in all {
        s.outside_mut().fates = [Fate::Lost { stored: true }].into();
        let sent = s.outside().sent.len();
        assert_eq!(change.make(&mut s), Ok(s.outside().epoch), "{change:?}");
        assert_eq!(s.outside().sent.len(), sent + 1);
    }
    well_formed(&s);
}

/// It wasn't stored, as far as anybody knows: no epoch came. So nobody knows,
/// and it isn't sent again by itself.
#[test]
fn a_lost_answer_that_nobody_can_look_up() {
    let mut s = service();
    s.outside_mut().fates = [Fate::Lost { stored: false }].into();
    assert_eq!(dave().make(&mut s).unwrap_err().why, Refusal::Unfinished);
    assert_eq!(s.outside().sent.len(), 1);
    // The next call looks at the tree first, and goes on if it is as it was.
    assert_eq!(dave().make(&mut s), Ok(2));
    assert!(is_there(&s, 1) && !is_there(&s, 2));

    // Stored, but this node doesn't have it yet.
    let mut s = service();
    s.outside_mut().stuck = Some(1);
    s.outside_mut().fates = [Fate::Lost { stored: true }].into();
    assert_eq!(dave().make(&mut s).unwrap_err().why, Refusal::Unfinished);
    // Asked again too early, the set names an epoch that is taken.
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::OTHERS));
    assert_eq!(s.outside().stored.len(), 1);
    well_formed(&s);
}

/// After a lost answer the next call reads on before it looks at anything. A
/// check that sends nothing would otherwise be made of the tree before.
#[test]
fn after_a_lost_answer_the_tree_is_read_first() {
    let mut s = service();
    let change = put_policy(
        "ours",
        "permit (principal in aspis::group::\"h\", action, resource is org::example::box);",
    );
    let Do::Change(asked) = &change else {
        panic!("not a change")
    };
    s.outside_mut().stuck = Some(1);
    s.outside_mut().fates = [Fate::Lost { stored: true }].into();
    assert_eq!(change.make(&mut s).unwrap_err().why, Refusal::Unfinished);
    s.outside_mut().stuck = None;
    let why = s.check(asked).unwrap_err().why;
    assert_eq!(why, Refusal::Conflict { index: 0 });
}

/// The answer was lost, the set was stored, and others came after it. All that
/// it wrote is there, so it was made.
#[test]
fn a_lost_answer_with_others_after_it() {
    let mut s = service();
    s.outside_mut().fates = [Fate::Lost { stored: true }].into();
    let (path, record) = realm::active(person(1_000), &[]);
    let was = None;
    s.outside_mut().after_lost = Some(vec![Change::Put { path, record, was }]);
    assert_eq!(dave().make(&mut s), Ok(2));
    assert_eq!((s.outside().sent.len(), s.outside().epoch), (1, 3));
    well_formed(&s);
}

/// The answer to a set that takes a record away was lost, nothing was stored,
/// and another set has that epoch. The record is still there, so it is sent
/// again.
#[test]
fn a_lost_answer_to_taking_away() {
    let mut s = service();
    let ours = "permit (principal in aspis::group::\"h\", action, resource is org::example::box);";
    made(&mut s, &put_policy("ours", ours));
    s.outside_mut().fates = [Fate::Lost { stored: false }].into();
    let (path, record) = realm::active(person(1_000), &[]);
    let was = None;
    s.outside_mut().after_lost = Some(vec![Change::Put { path, record, was }]);
    let sent = s.outside().sent.len();
    let change = remove_policy(&s, "ours", false);
    assert_eq!(change.make(&mut s), Ok(s.outside().epoch));
    assert_eq!(s.outside().sent.len(), sent + 2);
    let there = aspis_tree::Key::policy("ours").path();
    assert!(!s.outside().there.records.contains_key(&there));
}

/// The answer was lost, nothing was stored, and another set has that epoch.
/// Then it is certain, and the change is checked and sent again.
#[test]
fn a_lost_answer_whose_epoch_another_took() {
    let mut s = service();
    s.outside_mut().fates = [Fate::Lost { stored: false }].into();
    // The other one is there when the tree is read.
    let (path, record) = realm::active(person(1_000), &[]);
    let was = None;
    let other = vec![Change::Put { path, record, was }];
    s.outside_mut().after_lost = Some(other);
    assert_eq!(dave().make(&mut s), Ok(3));
    assert_eq!((s.outside().sent.len(), s.outside().stored.len()), (2, 1));
    assert!(is_there(&s, 1));

    // Two later epochs: the one in the middle can't be told any more.
    let mut s = service();
    s.outside_mut().fates = [Fate::Lost { stored: false }].into();
    let of = |n| {
        let (path, record) = realm::active(person(n), &[]);
        let was = None;
        Change::Put { path, record, was }
    };
    s.outside_mut().after_lost = Some(vec![of(1_000)]);
    s.outside_mut().and_then = Some(vec![of(1_001)]);
    assert_eq!(dave().make(&mut s).unwrap_err().why, Refusal::Unfinished);
    assert_eq!((s.outside().sent.len(), s.outside().stored.len()), (1, 0));
    well_formed(&s);
}

/// A limit on how often sets come: until it is over, no other set that adds
/// something is sent. **Revoking goes on.**
#[test]
fn not_now_is_kept_to() {
    let mut s = service();
    let path = give(&mut s, &Give::to(person(DAVE)));
    let wait = Duration::from_secs(30);
    s.outside_mut().fates = [Fate::NotNow(WaitsFor::RATE, Some(wait))].into();
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::RATE));
    assert_eq!(stop.retry_after, Some(wait));
    let sent = s.outside().sent.len();

    s.outside_mut().now += Duration::from_secs(10);
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::RATE));
    assert_eq!(stop.retry_after, Some(Duration::from_secs(20)));
    assert_eq!(s.outside().sent.len(), sent);
    revoke(&[path]).make(&mut s).unwrap();
    s.outside_mut().now += Duration::from_secs(20);
    dave().make(&mut s).unwrap();

    // Another reason to wait holds nothing back.
    s.outside_mut().fates = [Fate::NotNow(WaitsFor::AUTHORIZATION, None)].into();
    let stop = dave().make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::AUTHORIZATION));
    assert_eq!(stop.retry_after, Some(SOON));
    dave().make(&mut s).unwrap();
    well_formed(&s);
}

/// A policy that forbids something about a box by who owns it.
fn about_owners(condition: &str) -> String {
    format!(
        "forbid (principal, action, resource is org::example::box) when {{ \
         resource has owner && ({condition}) }};"
    )
}

/// **A rule that changes once an owner is removed is written, and the log says
/// which it is** (ADR 0085, rule 13). `check` logs nothing.
#[test]
fn a_rule_about_owners_is_said() {
    let his = format!("resource.owner in aspis::group::\"{}\"", group(1));
    let knows = format!("{his} || resource.owner.kind == \"revoked\"");
    let mut s = service();
    // One that asks for it, and one about nobody's owner.
    made(&mut s, &put_policy("knows", &about_owners(&knows)));
    made(&mut s, &dave());
    assert_eq!(s.outside().lines, Vec::<String>::new());

    let epoch = made(&mut s, &put_policy("a\n\"b\"", &about_owners(&his)));
    let [line] = &s.outside().lines[..] else {
        panic!("{:?}", s.outside().lines)
    };
    let start = format!("aspis.policy: with epoch {epoch} a policy was written that says");
    assert!(line.starts_with(&start), "{line}");
    let end = "The policy is \"a\\n\\\"b\\\"\", about {\"owner\"}";
    assert!(line.ends_with(end), "{line}");

    // A template says it once: the same again writes nothing.
    let template = put_template(
        "of-members",
        &[LOOK],
        &format!(
            "permit (principal in ?principal, action in [aspis::Action::\"{LOOK}\"], \
             resource == ?resource) when {{ resource has owner && {his} }};"
        ),
        None,
    );
    s.outside_mut().lines.clear();
    for _ in 0..2 {
        template.make(&mut s).unwrap();
        assert_eq!(s.outside().lines.len(), 1);
        let line = &s.outside().lines[0];
        assert!(line.contains("a template was written"), "{line}");
        assert!(line.contains("\"of-members\""), "{line}");
    }

    // The longest name, and still one line.
    s.outside_mut().lines.clear();
    let name = "\u{1b}".repeat(255);
    made(&mut s, &put_policy(&name, &about_owners(&his)));
    let [line] = &s.outside().lines[..] else {
        panic!("{:?}", s.outside().lines)
    };
    assert!(line.len() <= LINE && !line.contains('\u{1b}'), "{line}");
    assert!(line.contains("once an owner is removed"), "{line}");
}

/// **The rule that ADR 0085, rule 13 tells people to write is one that the
/// service takes,** with nothing to say of it. It is read from the record, so
/// the two can't differ.
#[test]
fn the_rule_of_the_record_is_taken() {
    const RECORD: &str =
        include_str!("../../../docs/decisions/0085-cedar-schemas-and-the-authzen-profile.md");
    let begin = "**A rule that has to outlast its owner names the state:** `";
    let (_, rest) = RECORD.split_once(begin).unwrap();
    let (text, _) = rest.split_once('`').unwrap();
    assert!(text.contains("|| resource.owner.kind == \"revoked\""));
    assert!(text.contains("<administrators>") && text.contains("<group>"));
    let text = text
        .replace("<administrators>", &group(ADMINS).to_string())
        .replace("<group>", &group(INNER).to_string());
    let mut s = service();
    made(&mut s, &put_policy("outlasts", &text));
    assert_eq!(s.outside().lines, Vec::<String>::new());

    // Without the way for administrators it is refused, as every rule about
    // all objects is (ADR 0092, rule 11).
    let way = format!(
        "unless {{ principal in aspis::group::\"{}\" && resource is aspis::policy }} ",
        group(ADMINS)
    );
    let short = text.replace(&way, "");
    assert_ne!(short, text);
    let why = put_policy("short", &short).make(&mut s).unwrap_err().why;
    let how = Lockout::FORM;
    assert!(
        matches!(why, Refusal::LocksOut { how: h, add: Some(_) } if h == how),
        "{why:?}"
    );
}

/// The log has it as well when the caller doesn't hear that it was stored, and
/// has nothing if it certainly wasn't.
#[test]
fn a_rule_about_owners_is_said_if_it_may_be_stored() {
    let of = about_owners("resource.owner.kind == \"external\"");
    let bad = about_owners("resource.owner.kind == \"external\" && resource.color == \"no\"");
    for (fate, says) in [
        (Fate::Unsigned, Some("with epoch 2")),
        (Fate::Lost { stored: true }, Some("with epoch 2")),
        (Fate::Lost { stored: false }, Some("which isn't known")),
        (Fate::NoSpace, None),
    ] {
        let mut s = service();
        s.outside_mut().fates = [fate].into();
        let _ = put_policy("p", &of).make(&mut s);
        let lines = &s.outside().lines;
        match says {
            Some(says) => assert!(lines.len() == 1 && lines[0].contains(says), "{lines:?}"),
            None => assert!(lines.is_empty(), "{lines:?}"),
        }
    }
    // Nor for one that is refused.
    let mut s = service();
    assert!(put_policy("p", &bad).make(&mut s).is_err());
    assert!(s.outside().lines.is_empty(), "{:?}", s.outside().lines);
}

/// A full disk, and a refusal that shows a fault here, which the log hears of
/// and the caller only as `internal`.
#[test]
fn no_space_and_a_fault() {
    let mut s = service();
    s.outside_mut().fates = [Fate::NoSpace, Fate::Fault].into();
    assert_eq!(dave().make(&mut s).unwrap_err().why, Refusal::NoSpace);
    assert!(s.outside().lines.is_empty());
    assert_eq!(dave().make(&mut s).unwrap_err().why, Refusal::Internal);
    let [line] = &s.outside().lines[..] else {
        panic!("{:?}", s.outside().lines)
    };
    assert!(line.contains("refused a checked set"), "{line}");
    assert!(s.outside().stored.is_empty());
}

/// What each error of the authorization service is to this one. Its first
/// three are the only ones after which a set may be on the disk, or has to be
/// checked again.
#[test]
fn what_the_authorization_service_answers() {
    let u = idl_rt::view::Unknown::default;
    let after = Some(Duration::from_secs(3));
    let of = |e: Error<'_>| NotMade::of(&e, after);
    let moved = Error::Moved(detail::Moved {
        epoch: 7,
        unknown_: u(),
    });
    assert_eq!(of(moved), NotMade::Moved(7));
    let unsigned = Error::Unsigned(detail::Unsigned {
        epoch: 7,
        unknown_: u(),
    });
    assert_eq!(of(unsigned), NotMade::Unsigned(7));
    assert_eq!(
        of(Error::Unfinished(detail::Unfinished { unknown_: u() })),
        NotMade::Unfinished
    );
    for (n, waits_for) in (1..=8).map(|n| (n, theirs::WaitsFor(n))) {
        let not_now = Error::NotNow(detail::NotNow {
            waits_for,
            unknown_: u(),
        });
        let waits_for = match waits_for {
            theirs::WaitsFor::RATE => WaitsFor::RATE,
            _ => WaitsFor::AUTHORIZATION,
        };
        let retry_after = after;
        assert_eq!(
            of(not_now),
            NotMade::NotNow {
                waits_for,
                retry_after
            },
            "{n}"
        );
    }
    for full in [
        Error::NoSpace(detail::NoSpace { unknown_: u() }),
        Error::LogFull(detail::LogFull { unknown_: u() }),
        Error::Spread(detail::Spread { unknown_: u() }),
    ] {
        assert_eq!(of(full), NotMade::NoSpace);
    }
    let covered = Error::Covered(detail::Covered {
        index: 3,
        unknown_: u(),
    });
    assert!(matches!(of(covered), NotMade::Fault(why) if why.contains("Covered")));
}

/// The latest that it can be, with the nanoseconds carried over, and never
/// past the last second there is.
#[test]
fn the_latest_that_it_can_be() {
    let latest = |seconds, nanos, within| {
        let at = aspis_policy::grants::Moment { seconds, nanos };
        let latest = Date { at, within }.latest();
        (latest.seconds, latest.nanos)
    };
    assert_eq!(latest(5, 999_999_999, Duration::from_nanos(1)), (6, 0));
    assert_eq!(latest(5, 1, Duration::new(2, 999_999_999)), (8, 0));
    assert_eq!(latest(-5, 0, Duration::from_secs(1)), (-4, 0));
    assert_eq!(latest(i64::MAX, 5, Duration::MAX), (i64::MAX, 4));
}
