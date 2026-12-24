// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The handler, by encoded messages through the generated dispatcher, as the
//! call runtime would bring them: each method, each error with all that it
//! says, and what stands in the envelope beside it.

mod common;

use std::time::Duration;

use aspis_interfaces::aspis::policy::v1::{
    MINOR, dispatch,
    errors::Error,
    methods,
    types::{Change as Asked, Fragment},
};
use aspis_policy_load::growth::Joined;
use aspis_policy_service::{
    Service,
    handler::Handler,
    look::nobody,
    outside::{NoTree, Realm},
    refusal::{
        EndFault, Excess, FragmentFault, GrantsLimit, Load, Lockout, NoTemplates, Part, Refusal,
        State, Stop, ValueFault, WaitsFor,
    },
};
use aspis_tree::Path;
use common::*;
use idl_rt::{
    cap::Rights,
    channel::{self, CapOps, CapsOut, Deadline, Fail, Request, Responder, SessionState},
    envelope::{self, MAX_ENVELOPE},
    error::{ErrorKey, LocalError, Outcome},
    meta::Identity,
    view::{Seq, Unknown},
    wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader, Writer},
};

/// What the service answers: a body, or an envelope.
type Answer = Result<Vec<u8>, Vec<u8>>;

/// The runtime's side of one call. No message of this interface has a
/// capability.
#[derive(Default)]
struct Reply(Option<Answer>);

impl CapOps for Reply {
    type Cap = ();
    fn dup(&mut self, (): &(), _: Deadline) -> Result<(), LocalError> {
        panic!("no capabilities")
    }
    fn attenuate(&mut self, (): &(), _: Rights) -> Result<(), LocalError> {
        panic!("no capabilities")
    }
    fn close(&mut self, (): ()) {}
    fn delete(&mut self, (): ()) {}
}

impl Responder for Reply {
    fn identify(&mut self, _: u8) -> Option<Identity<'static>> {
        None
    }

    fn reply(
        &mut self,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<()>,
    ) {
        assert_eq!(caps.into_iter().count(), 0);
        self.set(Ok(written(1 << 16, body)));
    }

    fn error(
        &mut self,
        fields: &envelope::Fields<'_>,
        detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) {
        let octets = written(MAX_ENVELOPE, &mut |w| envelope::encode(w, fields, detail));
        self.set(Err(octets));
    }
}

impl Reply {
    fn set(&mut self, answer: Answer) {
        assert!(self.0.is_none(), "answered twice");
        self.0 = Some(answer);
    }
}

fn written(
    most: usize,
    write: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Vec<u8> {
    let mut octets = vec![0; most];
    let mut w = Writer::new(&mut octets);
    write(&mut w).unwrap();
    let len = w.len();
    octets.truncate(len);
    octets
}

/// One call, by its method's number and its request's octets.
fn call(service: &mut Service<Model>, method: u16, body: &[u8]) -> Answer {
    let mut handler = Handler::<_, ()>::new(service, None);
    let request = Request {
        method,
        body,
        caps: &[],
        session: SessionState {
            minor: MINOR,
            remote: false,
        },
        badge: 1,
        request_id: [7; 16],
        deadline: None,
    };
    let mut reply = Reply::default();
    dispatch(&mut handler, request, &mut reply);
    reply.0.expect("no answer")
}

/// Encodes a request, makes the call, and decodes the reply into `$reply`.
macro_rules! ask {
    ($service:expr, $method:ident { $($field:ident: $value:expr),* $(,)? }, |$reply:pat_param| $then:expr) => {{
        let request = methods::$method::Request { $($field: $value,)* unknown_: Unknown::default() };
        let body = written(1 << 18, &mut |w| request.encode(w, &EncodeCx::ANY));
        let body = call($service, methods::$method::NUMBER, &body);
        let body = body.unwrap_or_else(|e| panic!("{}: {e:?}", stringify!($method)));
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        let mut r = Reader::new(&body);
        let $reply = methods::$method::Reply::decode(&mut r, &mut cx).unwrap();
        assert!(r.is_empty());
        $then
    }};
}

/// Every method once, one after the other, on one realm.
#[test]
fn every_method_answers() {
    let mut s = service();
    let dave = format!(
        "permit (principal == aspis::principal::\"{}\", action, resource is org::example::box);",
        person(DAVE)
    );
    let policy = new_policy("p", &dave, None);
    ask!(
        &mut s,
        check {
            change: Asked::PutPolicy(policy.clone())
        },
        |r| {
            assert_eq!((r.widened.iter().count(), r.widened_all), (0, 0));
        }
    );
    assert_eq!(s.outside().epoch, 1);
    ask!(&mut s, put_policy { policy: policy }, |r| assert_eq!(
        r.epoch,
        2
    ));
    let Do::Change(Asked::RemovePolicy(policy)) = remove_policy(&s, "p", false) else {
        panic!()
    };
    ask!(&mut s, remove_policy { policy: policy }, |r| assert_eq!(
        r.epoch,
        3
    ));

    let text = permits(&[LOOK], " when { resource has owner }");
    let Do::Change(Asked::PutTemplate(template)) = put_template("t", &[LOOK], &text, None) else {
        panic!()
    };
    let hash = ask!(&mut s, put_template { template: template }, |r| {
        assert_eq!(r.epoch, 4);
        r.template.iter().collect::<Vec<u8>>()
    });
    let hash = aspis_tree::Hash::from_octets(hash.try_into().unwrap());
    let give = Give {
        template: hash,
        passes: 1,
        ..Give::to(person(DAVE))
    };
    let path = ask!(
        &mut s,
        grant {
            grant: give.asked()
        },
        |r| {
            assert_eq!(r.epoch, 5);
            r.grant.iter().collect::<Vec<u8>>()
        }
    );
    let path = Path::from_octets(path.try_into().unwrap()).unwrap();
    assert_eq!(path, At(1, 1, 0, 0).path(&object(1)));
    ask!(
        &mut s,
        passed_on {
            issuer: nobody().octets(),
            after: None
        },
        |r| {
            let rows: Vec<_> = r.rows.iter().collect();
            assert_eq!((r.epoch, rows.len(), r.next.is_none()), (5, 1, true));
            assert!(rows[0].grant.iter().eq(path.octets()));
            assert_eq!(rows[0].grantee, person(DAVE).octets());
        }
    );
    ask!(
        &mut s,
        passed_on {
            issuer: nobody().octets(),
            after: Some(path_type(&path))
        },
        |r| {
            assert_eq!(r.rows.iter().count(), 0);
        }
    );
    let paths = [path_type(&path)];
    ask!(
        &mut s,
        revoke {
            grants: Seq::Slice(&paths)
        },
        |r| assert_eq!((r.epoch, r.changed), (6, true))
    );
    ask!(
        &mut s,
        revoke {
            grants: Seq::Slice(&paths)
        },
        |r| assert_eq!((r.epoch, r.changed), (6, false))
    );
    ask!(
        &mut s,
        start_over {
            object: object(1).octets()
        },
        |r| assert_eq!(r.epoch, 7)
    );
    ask!(
        &mut s,
        remove_template {
            template: hash_type(&hash)
        },
        |r| assert_eq!(r.epoch, 8)
    );

    let pile = include_str!("../../policy-load/tests/data/pile.cedarschema");
    let of = |s: &_, minor, text: &str| -> Vec<Fragment<'static>> {
        let Do::Change(Asked::PutFragment(new)) =
            put_fragments(s, &[(interface(100), minor, text)])
        else {
            panic!()
        };
        new.iter().collect()
    };
    let fragments = of(&s, 0, pile);
    ask!(
        &mut s,
        put_fragment {
            fragments: Seq::Slice(&fragments)
        },
        |r| {
            assert_eq!((r.epoch, r.widened_all), (9, 0));
        }
    );
}

/// More methods join than one answer names. It counts all of them.
#[test]
fn an_answer_names_the_first_that_joined() {
    let mut s = service();
    let text = |is_in: &str| {
        let methods: String = (10..40)
            .map(|n| {
                format!(
                    "  action \"org.example.pile/1/m{n}\"{is_in} appliesTo {{\n    principal: \
                     [aspis::principal],\n    resource: [org::example::box],\n    context: aspis::Context\n  }};\n"
                )
            })
            .collect();
        format!("namespace aspis {{\n  action \"org.example.pile/1/@all\";\n{methods}}}\n")
    };
    let of = |s: &_, minor, text: &str| {
        let Do::Change(change) = put_fragments(s, &[(interface(100), minor, text)]) else {
            panic!()
        };
        change
    };
    let change = of(&s, 0, &text(""));
    Do::Change(change).make(&mut s).unwrap();
    s.outside_mut().reach(2);
    let change = of(&s, 1, &text(" in [\"org.example.pile/1/@all\"]"));
    let first = |r: Seq<'_, aspis_interfaces::aspis::policy::v1::types::Joined<'_>>| {
        let first = r.iter().map(|j| Joined {
            method: j.method.to_string(),
            group: j.group.to_string(),
        });
        first.collect::<Vec<_>>()
    };
    ask!(
        &mut s,
        check {
            change: change.clone()
        },
        |r| {
            assert_eq!(r.widened_all, 30);
            let first = first(r.widened);
            assert_eq!(first.len(), 16);
            assert!(first.iter().all(|j| j.group == "org.example.pile/1/@all"));
        }
    );
    let Asked::PutFragment(fragments) = change else {
        panic!()
    };
    ask!(
        &mut s,
        put_fragment {
            fragments: fragments
        },
        |r| {
            assert_eq!((first(r.widened).len(), r.widened_all), (16, 30));
        }
    );
    assert_eq!(s.outside().lines.len(), 31);
}

/// **A caller that is no principal passes nothing on,** and every session of
/// M4 is one.
#[test]
fn pass_on_wants_a_principal() {
    let mut s = service();
    let above = give(
        &mut s,
        &Give {
            passes: 1,
            ..Give::to(person(DAVE))
        },
    );
    let Do::PassOn(_, grant) = Give::to(person(ALICE)).pass_on(None, &above) else {
        panic!()
    };
    let request = methods::pass_on::Request {
        grant: grant.clone(),
        unknown_: Unknown::default(),
    };
    let body = written(1 << 12, &mut |w| request.encode(w, &EncodeCx::ANY));
    let envelope = call(&mut s, methods::pass_on::NUMBER, &body).unwrap_err();
    let error = envelope::decode(&envelope).unwrap();
    assert!(matches!(
        decoded(error.key, error.detail),
        Error::NoPrincipal(_)
    ));

    // With one, which C39 brings.
    let who = Some(person(DAVE));
    let mut handler = Handler::<_, ()>::new(&mut s, who);
    let cx = channel::Ctx {
        session: SessionState {
            minor: MINOR,
            remote: false,
        },
        caps: &[],
        badge: 1,
        request_id: [7; 16],
        deadline: None,
    };
    use aspis_interfaces::aspis::policy::v1::Server;
    let reply = handler.pass_on(&cx, request).unwrap();
    assert_eq!(reply.epoch, 3);
}

fn decoded<'a>(key: ErrorKey, detail: &'a [u8]) -> Error<'a> {
    let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
    Error::decode(key.code, detail, &mut cx).unwrap()
}

/// Every refusal comes out as the error of its name, with all of its values,
/// however long its texts are, and fits an envelope.
#[test]
fn every_error_has_its_place() {
    let path = At(1, 1, 0, 0).path(&object(1));
    let long = |n| "é".repeat(n);
    let latest = aspis_policy::grants::Moment {
        seconds: 5,
        nanos: 6,
    };
    let all = [
        Refusal::NotValid {
            at: Some(path),
            why: long(256),
        },
        Refusal::NotATemplate {
            misfit: NoTemplates::ACTIONS,
            name: Some(long(163)),
        },
        Refusal::OpenPermit,
        Refusal::Protected,
        Refusal::ExternalGrantee,
        Refusal::LocksOut {
            how: Lockout::FORM,
            add: Some(long(100)),
        },
        Refusal::Unusable {
            part: Part::ABOVE,
            state: State::NOT_ACTIVE,
        },
        Refusal::Exceeds(Excess::TEMPLATE),
        Refusal::NotLoaded {
            what: Load::STORED,
            why: long(256),
        },
        Refusal::UnknownAbove { left: long(256) },
        Refusal::NoSuchValue {
            how: ValueFault::UNKNOWN,
            attribute: "a".repeat(63),
            name: Some(long(256)),
        },
        Refusal::TooManyGrants(GrantsLimit::PASSED_ON),
        Refusal::BadEnd {
            how: EndFault::AFTER_ABOVE,
            latest: Some(latest),
        },
        Refusal::NoPrincipal,
        Refusal::Needed,
        Refusal::Conflict { index: 7 },
        Refusal::Covered,
        Refusal::InUse { grant: path },
        Refusal::BadFragment {
            index: 3,
            why: FragmentFault::LOST,
            name: Some("m".repeat(326)),
        },
        Refusal::BadChange,
        Refusal::UsedUp,
        Refusal::NoSpace,
        Refusal::NotNow(WaitsFor::RATE),
        Refusal::Unsigned { epoch: 9 },
        Refusal::Unfinished,
        Refusal::Internal,
    ];
    for why in all {
        let retry_after = Some(Duration::from_nanos(1_234));
        let stop = Stop {
            why: why.clone(),
            retry_after,
            line: None,
        };
        let mut reply = Reply::default();
        channel::fail(&mut reply, Fail::<Error<'_>>::from(stop));
        let octets = reply.0.unwrap().unwrap_err();
        let raw = envelope::decode(&octets).unwrap();
        assert_eq!(raw.retry_after, Some(1_234));
        let error = decoded(raw.key, raw.detail);
        let said = format!("{error:?}");
        assert_eq!(error.name(), Some(&*snake(&why)));
        // Each value, as the refusal has it.
        let values: Vec<String> = match &why {
            Refusal::NotValid { why, .. } | Refusal::NotLoaded { why, .. } => vec![why.clone()],
            Refusal::NotATemplate {
                name: Some(name), ..
            } => vec![name.clone()],
            Refusal::LocksOut { add: Some(add), .. } => vec![add.clone()],
            Refusal::Unusable { part, state } => vec![format!("{part:?}"), format!("{state:?}")],
            Refusal::Exceeds(how) => vec![format!("{how:?}")],
            Refusal::UnknownAbove { left } => vec![left.clone()],
            Refusal::NoSuchValue {
                attribute, name, ..
            } => {
                vec![attribute.clone(), name.clone().unwrap()]
            }
            Refusal::TooManyGrants(limit) => vec![format!("{limit:?}")],
            Refusal::BadEnd { .. } => vec!["seconds: 5".into(), "nanos: 6".into()],
            Refusal::Conflict { index } => vec![format!("index: {index}")],
            Refusal::BadFragment {
                name: Some(name), ..
            } => vec!["index: 3".into(), name.clone()],
            Refusal::NotNow(waits_for) => vec![format!("{waits_for:?}")],
            Refusal::Unsigned { epoch } => vec![format!("epoch: {epoch}")],
            _ => Vec::new(),
        };
        for value in values {
            assert!(said.contains(&value), "{said} lacks {value}");
        }
        match error {
            Error::InUse(e) => assert!(e.grant.iter().eq(path.octets())),
            Error::NotValid(e) => assert!(e.at.unwrap().iter().eq(path.octets())),
            _ => {}
        }
        let never_made = matches!(why, Refusal::Unsigned { .. } | Refusal::Unfinished);
        assert!(never_made || raw.outcome == Outcome::Refused || why == Refusal::Internal);
    }
}

/// A tree that is too old is the runtime's own error, as at a decision point,
/// with the time of the next look.
#[test]
fn a_stale_tree_is_a_system_error() {
    let mut s = service();
    let retry_after = Duration::from_secs(3);
    s.outside_mut().no_tree = Some(NoTree::TooOld { retry_after });
    let request = methods::start_over::Request {
        object: object(1).octets(),
        unknown_: Unknown::default(),
    };
    let body = written(64, &mut |w| request.encode(w, &EncodeCx::ANY));
    let octets = call(&mut s, methods::start_over::NUMBER, &body).unwrap_err();
    let raw = envelope::decode(&octets).unwrap();
    assert_eq!(raw.retry_after, Some(3_000_000_000));
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let error = idl_rt::rpc::v1::errors::Error::decode(raw.key.code, raw.detail, &mut cx).unwrap();
    assert!(
        matches!(error, idl_rt::rpc::v1::errors::Error::TreeTooStale(_)),
        "{error:?}"
    );
}

/// Text of a policy can't break an answer: what no text of an interface may
/// hold comes out as something else.
#[test]
fn an_odd_text_is_refused_like_any_other() {
    let mut s = service();
    let odd = format!(
        "permit (principal == aspis::principal::\"{}\", action == aspis::Action::\"{LOOK}\", \
         resource is org::example::box) when {{ resource.color == \"\\0\\u{{FFFE}}{}\" }};",
        person(DAVE),
        "é".repeat(300)
    );
    let policy = new_policy("p", &odd, None);
    let request = methods::put_policy::Request {
        policy,
        unknown_: Unknown::default(),
    };
    let body = written(1 << 13, &mut |w| request.encode(w, &EncodeCx::ANY));
    let octets = call(&mut s, methods::put_policy::NUMBER, &body).unwrap_err();
    let raw = envelope::decode(&octets).unwrap();
    let Error::NoSuchValue(e) = decoded(raw.key, raw.detail) else {
        panic!()
    };
    let name = e.name.unwrap();
    assert!(
        name.starts_with("\u{fffd}\u{fffd}é") && name.len() <= 512,
        "{name:?}"
    );
}
