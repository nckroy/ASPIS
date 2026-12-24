// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader of requests: it takes everything that `aspis-authzen` writes
//! and reads it back, holds each limit, and refuses what it can't honor.

use std::{fmt::Debug, num::NonZeroU64};

use aspis_authzen::{
    self as authzen, Attributes, Channel, Entity, EnumValue, MAX_ATTRIBUTES, MAX_EVALUATIONS,
    MAX_NESTING, MAX_PAGE_TOKEN, MAX_PARENTS, MAX_SCOPES, MAX_STRING, MAX_TEXT, MAX_VALUES,
    Principal, Semantic,
};
use aspis_object_id::ObjectId;
use aspis_policy::{
    limits::ATTRIBUTE_LEVELS,
    request::{Context, Fault, evaluate, evaluations, named, search_action, search_subject},
};
use idl_rt::json::is_i_json;

const READ: &str = "aspis.file/1/read";
const WRITE: &str = "aspis.file/1/write";

fn id(n: u8) -> ObjectId {
    let mut octets = [0xab; 32];
    octets[31] = n;
    ObjectId::from_octets(octets)
}

const ANN: u8 = 1;
const FILE: u8 = 2;
const DIRECTORY: u8 = 3;
const NODE: u8 = 4;

const LOCAL: authzen::Context<'static> = authzen::Context {
    token: None,
    channel: Channel::Local,
    min_epoch: None,
};

fn ann_as_an_owner() -> Entity<'static> {
    Entity {
        kind: "aspis.principal",
        id: id(ANN),
    }
}

/// A resource whose attributes a closure writes.
struct With<F>(F, Vec<Entity<'static>>);

impl<F: Fn(&mut Attributes<'_, '_>)> authzen::Resource for With<F> {
    fn kind(&self) -> &str {
        "aspis.file"
    }

    fn id(&self) -> ObjectId {
        id(FILE)
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        (self.0)(w);
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.1
    }
}

fn parents(n: usize) -> Vec<Entity<'static>> {
    let one = Entity {
        kind: "aspis.directory",
        id: id(DIRECTORY),
    };
    vec![one; n]
}

fn full<'a>(scopes: &'a [&'a str]) -> authzen::Context<'a> {
    authzen::Context {
        token: Some(authzen::Token {
            iss: "https://idp.example/\"é\\",
            scopes,
            exp: i64::MAX as u64,
            acr: Some("urn:example:mfa"),
            auth_time: Some(0),
        }),
        channel: Channel::Remote(id(NODE)),
        min_epoch: NonZeroU64::new(u64::MAX),
    }
}

/// The two say the same.
#[track_caller]
fn same(got: &Context, wrote: &authzen::Context<'_>) {
    assert_eq!(got.channel, wrote.channel);
    assert_eq!(got.min_epoch, wrote.min_epoch);
    assert_eq!(got.token.is_some(), wrote.token.is_some());
    if let (Some(got), Some(wrote)) = (&got.token, &wrote.token) {
        assert_eq!(got.iss, wrote.iss);
        assert_eq!(got.scopes, wrote.scopes);
        assert_eq!(Ok(got.exp), i64::try_from(wrote.exp));
        assert_eq!(got.acr.as_deref(), wrote.acr);
        assert_eq!(got.auth_time.map(|t| t as u64), wrote.auth_time);
    }
}

fn buffer() -> Vec<u8> {
    vec![0xff; MAX_TEXT]
}

#[test]
fn it_reads_what_the_library_writes() {
    let scopes = ["aspis.file/1/@read", "openid", ""];
    let attributes = With(
        |w: &mut Attributes| {
            w.bool("hidden", true);
            w.u64("size", 5);
            w.string("title", "a\"\u{1}é\u{10348}/\\");
            w.entity("owner", ann_as_an_owner());
            w.record("place", |r| r.flags("marks", &["heavy"], 8));
        },
        parents(2),
    );
    let plain = With(|_: &mut Attributes| {}, vec![]);
    for context in [&LOCAL, &full(&scopes), &full(&[])] {
        let mut buf = buffer();
        let text = authzen::evaluate(&mut buf, Principal(id(ANN)), context, READ, &attributes);
        let text = text.unwrap();
        let got = evaluate(text).unwrap();
        assert_eq!(got.subject, id(ANN));
        same(&got.context, context);
        assert_eq!(got.question.action, READ);
        let resource = &got.question.resource;
        assert_eq!(resource.object.kind, "aspis.file");
        assert_eq!(resource.object.id, id(FILE));
        assert_eq!(resource.parents.len(), 2);
        assert_eq!(resource.parents[1].kind, "aspis.directory");
        assert_eq!(resource.parents[1].id, id(DIRECTORY));
        let names: Vec<_> = resource.attributes.iter().map(|a| &*a.name).collect();
        assert_eq!(names, ["hidden", "size", "title", "owner", "place"]);
        let value = |n: usize| resource.attributes[n].value;
        assert_eq!(value(0).bool(), Some(true));
        assert_eq!(value(1).string().and_then(|s| s.number()), Some(5));
        let title: String = value(2).string().unwrap().chars().collect();
        assert_eq!(title, "a\"\u{1}é\u{10348}/\\");
        let owner = named(value(3)).unwrap();
        assert_eq!((&*owner.kind, owner.id), ("aspis.principal", id(ANN)));
        assert_eq!(value(4).object().unwrap().count(), 1);

        let questions: [(&str, &dyn authzen::Resource); 2] = [(READ, &attributes), (WRITE, &plain)];
        for semantic in [
            Semantic::ExecuteAll,
            Semantic::DenyOnFirstDeny,
            Semantic::PermitOnFirstPermit,
        ] {
            let mut buf = buffer();
            let ann = Principal(id(ANN));
            let text = authzen::evaluations(&mut buf, ann, context, semantic, &questions);
            let got = evaluations(text.unwrap()).unwrap();
            assert_eq!((got.subject, got.semantic), (id(ANN), semantic));
            same(&got.context, context);
            let actions: Vec<_> = got.questions.iter().map(|q| &*q.action).collect();
            assert_eq!(actions, [READ, WRITE]);
            assert_eq!(got.questions[0].resource.attributes.len(), 5);
            assert_eq!(got.questions[1].resource.attributes.len(), 0);
        }
        for page in [None, Some("a token\"é")] {
            let mut buf = buffer();
            let text = authzen::search_subject(&mut buf, context, READ, &attributes, page);
            let got = search_subject(text.unwrap()).unwrap();
            same(&got.context, context);
            assert_eq!(got.question.action, READ);
            assert_eq!(got.question.resource.parents.len(), 2);
            assert_eq!(got.page.as_deref(), page);

            let mut buf = buffer();
            let ann = Principal(id(ANN));
            let text = authzen::search_action(&mut buf, ann, context, &attributes, page);
            let got = search_action(text.unwrap()).unwrap();
            assert_eq!(got.subject, id(ANN));
            same(&got.context, context);
            assert_eq!(got.resource.attributes.len(), 5);
            assert_eq!(got.page.as_deref(), page);
        }
    }
}

/// The parts of a request, to be put together by hand.
#[derive(Clone)]
struct Parts {
    subject: String,
    action: String,
    resource: String,
    context: String,
}

fn entity(kind: &str, n: u8) -> String {
    format!(r#"{{"type":"{kind}","id":"{}"}}"#, id(n))
}

fn resource(properties: &str) -> String {
    let id = id(FILE);
    format!(r#"{{"type":"aspis.file","id":"{id}","properties":{{{properties}}}}}"#)
}

fn parts() -> Parts {
    Parts {
        subject: entity("aspis.principal", ANN),
        action: format!(r#"{{"name":"{READ}"}}"#),
        resource: resource(""),
        context: r#"{"aspis":{"channel":"local"}}"#.into(),
    }
}

impl Parts {
    fn text(&self) -> String {
        self.with("")
    }

    /// The request, and more members behind the four.
    fn with(&self, more: &str) -> String {
        let Self {
            subject,
            action,
            resource,
            context,
        } = self;
        format!(
            r#"{{"subject":{subject},"action":{action},"resource":{resource},"context":{context}{more}}}"#
        )
    }
}

/// What a request with these properties comes to.
fn asked(properties: &str) -> Result<usize, Fault> {
    let mut parts = parts();
    parts.resource = resource(properties);
    let text = parts.text();
    assert!(is_i_json(&text), "{text}");
    evaluate(&text).map(|e| e.question.resource.attributes.len())
}

fn about(aspis: &str) -> Result<Context, Fault> {
    let mut parts = parts();
    parts.context = format!(r#"{{"aspis":{{{aspis}}}}}"#);
    evaluate(&parts.text()).map(|e| e.context)
}

const SHAPE: Option<Fault> = Some(Fault::Shape);
const LIMIT: Option<Fault> = Some(Fault::Limit);
const SYNTAX: Option<Fault> = Some(Fault::Syntax);

#[track_caller]
fn refused<T: Debug>(got: Result<T, Fault>, want: Option<Fault>, what: &str) {
    assert_eq!(got.err(), want, "{what}");
}

/// The order of the members and the whitespace between them say nothing.
#[test]
fn any_order_and_any_spaces() {
    let p = parts();
    let text = format!(
        "\n{{ \"context\" : {},\t\"resource\":{} ,\r\n \"\\u0061ction\":{}, \"subject\":{}}} ",
        p.context, p.resource, p.action, p.subject
    );
    let got = evaluate(&text).unwrap();
    assert_eq!((got.subject, &*got.question.action), (id(ANN), READ));
    let swapped = format!(r#"{{"id":"{}","type":"aspis.principal"}}"#, id(ANN));
    let mut p = parts();
    p.subject = swapped;
    assert_eq!(evaluate(&p.text()).unwrap().subject, id(ANN));
    // An object without properties has no attributes and no parents.
    p.resource = entity("aspis.file", FILE);
    let text = p.text();
    let got = evaluate(&text).unwrap().question.resource;
    assert!(got.parents.is_empty() && got.attributes.is_empty());
}

#[test]
fn what_isnt_one_value_is_a_syntax_fault() {
    let good = parts().text();
    let twice = parts().with(&format!(r#","subject":{}"#, parts().subject));
    let deep = format!("{}{}", "[".repeat(33), "]".repeat(33));
    let attribute_twice = {
        let mut p = parts();
        p.resource = resource(r#""a":true,"a":false"#);
        p.text()
    };
    let texts = [
        "",
        " ",
        "nope",
        &good[..good.len() - 1],
        &format!("{good}{good}"),
        &format!("\u{feff}{good}"),
        // A name twice, also written in another way, and deep inside.
        &twice,
        &parts().with(r#","x":1,"\u0078":1"#),
        &attribute_twice,
        &parts().with(&format!(r#","x":{deep}"#)),
        "{\"a\":\"\u{1}\"}",
        "{\"a\":\"\u{fffe}\"}",
        r#"{"a":"\ud800"}"#,
    ];
    for text in texts {
        refused(evaluate(text), SYNTAX, text);
        refused(evaluations(text), SYNTAX, text);
        refused(search_subject(text), SYNTAX, text);
        refused(search_action(text), SYNTAX, text);
    }
    for text in ["[]", "null", "1", "\"a\"", "{}", "true"] {
        refused(evaluate(text), SHAPE, text);
        refused(evaluations(text), SHAPE, text);
        refused(search_subject(text), SHAPE, text);
        refused(search_action(text), SHAPE, text);
    }
}

/// Each member that AuthZEN defines, where a method can't honor it.
#[test]
fn what_cant_be_honored_is_refused() {
    let p = parts();
    let one = format!(r#"{{"action":{},"resource":{}}}"#, p.action, p.resource);
    let batch = format!(r#","evaluations":[{one}]"#);
    let options = r#","options":{"evaluations_semantic":"execute_all"}"#;
    let page = r#","page":{"token":"t"}"#;
    for (more, what) in [(&*batch, "batch"), (options, "options"), (page, "page")] {
        refused(evaluate(&p.with(more)), SHAPE, what);
    }

    let (subject, context) = (&p.subject, &p.context);
    let whole = |questions: &str, more: &str| {
        let text = format!(
            r#"{{"subject":{subject},"evaluations":[{questions}],"context":{context}{more}}}"#
        );
        evaluations(&text).map(|e| e.questions.len())
    };
    assert_eq!(whole(&one, ""), Ok(1));
    assert_eq!(whole(&format!("{one},{one}"), options), Ok(2));
    // For the whole batch.
    refused(
        whole(&one, &format!(r#","action":{}"#, p.action)),
        SHAPE,
        "action",
    );
    let more = format!(r#","resource":{}"#, p.resource);
    refused(whole(&one, &more), SHAPE, "resource");
    refused(whole(&one, page), SHAPE, "page");
    // A question's own. That it says the same as the batch changes nothing,
    // and neither does its place among the questions.
    for (name, value) in [
        ("subject", &**subject),
        ("context", context),
        ("evaluations", "[]"),
        ("options", "{}"),
        ("page", "{}"),
        ("subject", "null"),
    ] {
        let own = format!(
            r#"{{"action":{},"resource":{},"{name}":{value}}}"#,
            p.action, p.resource
        );
        refused(whole(&own, ""), SHAPE, name);
        refused(whole(&format!("{one},{own}"), ""), SHAPE, name);
    }
    for question in [
        "{}",
        "null",
        &format!(r#"{{"action":{}}}"#, p.action),
        &format!(r#"{{"resource":{}}}"#, p.resource),
    ] {
        refused(whole(question, ""), SHAPE, question);
    }
    for (options, want) in [
        (r#"{"evaluations_semantic":"execute_all"}"#, None),
        (r#"{"evaluations_semantic":"permit_on_first_permit"}"#, None),
        ("{}", None),
        (r#"{"evaluations_semantic":"Execute_all"}"#, SHAPE),
        (r#"{"evaluations_semantic":1}"#, SHAPE),
        ("null", SHAPE),
    ] {
        let more = format!(r#","options":{options}"#);
        refused(whole(&one, &more), want, options);
    }

    // A search has no batch, and what it searches for isn't given.
    let kind = r#"{"type":"aspis.principal"}"#;
    let search = |subject: &str, more: &str| {
        let mut p = parts();
        p.subject = subject.into();
        search_subject(&p.with(more)).map(|s| s.page)
    };
    assert_eq!(search(kind, page), Ok(Some("t".into())));
    refused(search(subject, ""), SHAPE, "an ID in a subject search");
    refused(search(kind, options), SHAPE, "options");
    refused(search(kind, &batch), SHAPE, "batch");
    refused(
        search_action(&p.text()),
        SHAPE,
        "an action in an action search",
    );
    // Properties that nobody may give.
    let mut p = parts();
    p.subject = p.subject.replace('}', r#","properties":{}}"#);
    refused(evaluate(&p.text()), SHAPE, "subject.properties");
    let mut p = parts();
    p.action = p.action.replace('}', r#","properties":{}}"#);
    refused(evaluate(&p.text()), SHAPE, "action.properties");
    let parent = entity("aspis.directory", 3).replace('}', r#","properties":{}}"#);
    refused(
        asked(&format!(r#""@parents":[{parent}]"#)),
        SHAPE,
        "parent.properties",
    );
}

/// What AuthZEN doesn't define is passed over outside `context`, as its
/// section 10.1.1 asks.
#[test]
fn unknown_members_are_passed_over() {
    let mut p = parts();
    p.subject = p.subject.replace('}', r#","x":[1.5e3]}"#);
    p.action = p.action.replace('}', r#","x":null}"#);
    p.resource = p.resource.replacen('{', r#"{"x":{"y":"z"},"#, 1);
    assert!(evaluate(&p.with(r#","x":{"subject":1}"#)).is_ok());
}

#[test]
fn each_required_member_is_required() {
    let whole = parts().text();
    for name in ["subject", "action", "resource", "context"] {
        let without = whole.replacen(&format!("\"{name}\""), "\"x\"", 1);
        refused(evaluate(&without), SHAPE, name);
    }
    for (from, to) in [
        // Not the one type of a subject.
        ("aspis.principal", "aspis.node"),
        ("aspis.principal", "user"),
        (r#""type":"aspis.principal""#, r#""type":7"#),
        (r#""type":"aspis.principal","#, ""),
        // Not a method.
        (READ, "aspis.file/1/@read"),
        (READ, "aspis.file/1/*"),
        (READ, "read"),
        (READ, ""),
        (READ, "aspis.file/01/read"),
        // Not a type's name.
        ("aspis.file\"", "file name\""),
        ("aspis.file\"", "\""),
    ] {
        let text = whole.replacen(from, to, 1);
        assert_ne!(text, whole, "{from}");
        refused(evaluate(&text), SHAPE, to);
    }
    let long = format!("aspis.{}/1/read", "a".repeat(400));
    refused(evaluate(&whole.replace(READ, &long)), SHAPE, "a long name");
    // An ID has one written form.
    for n in [ANN, FILE] {
        let text = id(n).to_string();
        for bad in [
            text.to_uppercase(),
            text[1..].into(),
            format!("{text}0"),
            String::new(),
        ] {
            refused(evaluate(&whole.replace(&text, &bad)), SHAPE, &bad);
        }
    }
}

/// `context` holds what ASPIS knows and nothing else, but for the two that a
/// caller can't say.
#[test]
fn the_context_is_strict() {
    let node = id(NODE);
    let local = r#""channel":"local""#;
    let remote = format!(r#""channel":"remote","node":"{node}""#);
    assert_eq!(about(local).unwrap().channel, Channel::Local);
    assert_eq!(about(&remote).unwrap().channel, Channel::Remote(node));
    // What a caller says of the two is ignored, whatever it is.
    for ignored in [
        r#""epoch":"9""#,
        r#""epoch":null"#,
        r#""action_scopes":["aspis.file/1/@read"]"#,
        r#""action_scopes":7"#,
    ] {
        let got = about(&format!("{ignored},{local}"));
        assert_eq!(got, about(local), "{ignored}");
    }
    let bad = [
        "",
        r#""channel":"near""#,
        r#""channel":true"#,
        r#""channel":"remote""#,
        &format!(r#"{local},"node":"{node}""#),
        &format!(r#""node":"{node}""#),
        r#""channel":"remote","node":"x""#,
        &format!(r#"{local},"min_epoch":"0""#),
        &format!(r#"{local},"min_epoch":"01""#),
        &format!(r#"{local},"min_epoch":5"#),
        &format!(r#"{local},"min_epoch":"-1""#),
        &format!(r#"{local},"min_epoch":"18446744073709551616""#),
        &format!(r#"{local},"min_epoch":null"#),
        &format!(r#"{local},"token":null"#),
        &format!(r#"{local},"admin":true"#),
        &format!(r#"{local},"now":"5""#),
        &format!(r#"{local},"Epoch":"5""#),
    ];
    for aspis in bad {
        refused(about(aspis), SHAPE, aspis);
    }
    for context in [
        "{}",
        "null",
        r#"{"aspis":null}"#,
        r#"{"aspis":{"channel":"local"},"time":"now"}"#,
        r#"{"time":"now","aspis":{"channel":"local"}}"#,
        r#"{"time":"now"}"#,
    ] {
        let mut p = parts();
        p.context = context.into();
        refused(evaluate(&p.text()), SHAPE, context);
    }

    let good = r#""iss":"i","scopes":["a"],"exp":"5""#;
    let token = |claims: &str| {
        about(&format!(r#"{local},"token":{{{claims}}}"#)).map(|c| c.token.unwrap().exp)
    };
    assert_eq!(token(good), Ok(5));
    assert_eq!(
        token(&good.replace("5", &i64::MAX.to_string())),
        Ok(i64::MAX)
    );
    for claims in [
        r#""scopes":["a"],"exp":"5""#,
        r#""iss":"i","exp":"5""#,
        r#""iss":"i","scopes":["a"]"#,
        r#""iss":1,"scopes":["a"],"exp":"5""#,
        r#""iss":"i","scopes":"a","exp":"5""#,
        r#""iss":"i","scopes":[1],"exp":"5""#,
        r#""iss":"i","scopes":["a"],"exp":5"#,
        r#""iss":"i","scopes":["a"],"exp":"9223372036854775808""#,
        &format!(r#"{good},"acr":null"#),
        &format!(r#"{good},"auth_time":"-1""#),
        &format!(r#"{good},"auth_time":"9223372036854775808""#),
        &format!(r#"{good},"sub":"ann""#),
    ] {
        refused(token(claims), SHAPE, claims);
    }
}

/// A token's claims never reach a log.
#[test]
fn a_token_prints_nothing() {
    let claims = r#""token":{"iss":"secret","scopes":["secret"],"exp":"5"}"#;
    let got = about(&format!(r#""channel":"local",{claims}"#)).unwrap();
    let text = format!("{got:?}");
    assert!(
        text.contains("Token(..)") && !text.contains("secret"),
        "{text}"
    );
}

fn many(n: usize, one: impl Fn(usize) -> String) -> String {
    (0..n).map(one).collect::<Vec<_>>().join(",")
}

/// Each limit, at it and one past it.
#[test]
fn each_limit_holds() {
    // The whole text.
    let text = parts().text();
    let padded = |len: usize| format!("{text}{}", " ".repeat(len - text.len()));
    assert!(evaluate(&padded(MAX_TEXT)).is_ok());
    refused(evaluate(&padded(MAX_TEXT + 1)), LIMIT, "text");
    // Before anything else is looked at.
    refused(evaluate(&"x".repeat(MAX_TEXT + 1)), LIMIT, "not JSON");

    // A string, counted as the library counts it: as it is written, with its
    // escapes. It counts wherever it stands.
    let string = |n: usize| {
        let escapes = r"\u00e9".repeat(n / 6);
        asked(&format!(r#""a":"{escapes}{}""#, "x".repeat(n % 6)))
    };
    assert_eq!(string(MAX_STRING), Ok(1));
    refused(string(MAX_STRING + 1), LIMIT, "string");
    let elsewhere =
        |n| evaluate(&parts().with(&format!(r#","x":"{}""#, "a".repeat(n)))).map(|_| ());
    assert_eq!(elsewhere(MAX_STRING), Ok(()));
    refused(
        elsewhere(MAX_STRING + 1),
        LIMIT,
        "a string that is passed over",
    );

    // Values: those of the rest, one for the array, and its own.
    let rest = {
        let whole = aspis_authzen::value::Value::of(&text);
        whole.size().values
    };
    let values = |n: usize| {
        let of = n - rest - 1;
        asked(&format!(r#""a":[{}]"#, many(of, |_| "true".into())))
    };
    assert_eq!(values(MAX_VALUES), Ok(1));
    refused(values(MAX_VALUES + 1), LIMIT, "values");

    // Attributes. JSON's reader has the same limit on members.
    let attributes = |n| asked(&many(n, |i| format!(r#""a{i}":true"#)));
    assert_eq!(attributes(MAX_ATTRIBUTES), Ok(MAX_ATTRIBUTES));
    let mut p = parts();
    p.resource = resource(&many(MAX_ATTRIBUTES + 1, |i| format!(r#""a{i}":true"#)));
    refused(evaluate(&p.text()), SYNTAX, "attributes");

    let parent = entity("aspis.directory", DIRECTORY);
    let parents = |n| asked(&format!(r#""@parents":[{}]"#, many(n, |_| parent.clone())));
    assert_eq!(parents(0), Ok(0));
    assert_eq!(parents(MAX_PARENTS), Ok(0));
    refused(parents(MAX_PARENTS + 1), LIMIT, "parents");

    let scopes = |n| {
        let scopes = many(n, |_| r#""s""#.into());
        let token = format!(r#""token":{{"iss":"i","scopes":[{scopes}],"exp":"5"}}"#);
        about(&format!(r#""channel":"local",{token}"#)).map(|c| c.token.unwrap().scopes.len())
    };
    assert_eq!(scopes(MAX_SCOPES), Ok(MAX_SCOPES));
    refused(scopes(MAX_SCOPES + 1), LIMIT, "scopes");

    let p = parts();
    let one = format!(r#"{{"action":{},"resource":{}}}"#, p.action, p.resource);
    let batch = |n| {
        let (subject, context) = (&p.subject, &p.context);
        let questions = many(n, |_| one.clone());
        let text =
            format!(r#"{{"subject":{subject},"context":{context},"evaluations":[{questions}]}}"#);
        evaluations(&text).map(|e| e.questions.len())
    };
    assert_eq!(batch(MAX_EVALUATIONS), Ok(MAX_EVALUATIONS));
    refused(batch(MAX_EVALUATIONS + 1), LIMIT, "questions");
    refused(batch(0), SHAPE, "no question");

    let page = |page: &str| {
        let mut p = parts();
        p.subject = r#"{"type":"aspis.principal"}"#.into();
        search_subject(&p.with(&format!(r#","page":{page}"#))).map(|s| s.page.unwrap().len())
    };
    let token = |n| page(&format!(r#"{{"token":"{}"}}"#, "t".repeat(n)));
    assert_eq!(token(1), Ok(1));
    assert_eq!(token(MAX_PAGE_TOKEN), Ok(MAX_PAGE_TOKEN));
    refused(token(MAX_PAGE_TOKEN + 1), LIMIT, "page token");
    refused(token(0), SHAPE, "an empty page token");
    for bad in [
        "{}",
        "null",
        r#"{"token":1}"#,
        r#"{"token":"t","limit":5}"#,
        r#"{"token":"t","properties":{}}"#,
    ] {
        refused(page(bad), SHAPE, bad);
    }
}

/// The library nests [`MAX_NESTING`] deep, and an entity or a set of flags in
/// the innermost record is a level more.
#[test]
fn attributes_nest_so_deep() {
    fn records(r: &mut authzen::Attributes<'_, '_>, more: usize) {
        if more == 0 {
            r.entity("a", ann_as_an_owner());
        } else {
            r.record("a", |r| records(r, more - 1));
        }
    }
    assert_eq!(ATTRIBUTE_LEVELS, MAX_NESTING + 1);
    let mut deepest = 0;
    for depth in 0..=MAX_NESTING + 1 {
        let deep = With(|w: &mut Attributes| records(w, depth), vec![]);
        let mut buf = buffer();
        if let Ok(text) = authzen::evaluate(&mut buf, Principal(id(ANN)), &LOCAL, READ, &deep) {
            let got = evaluate(text).unwrap();
            deepest = got.question.resource.attributes[0].value.size().levels;
        }
    }
    assert_eq!(deepest, ATTRIBUTE_LEVELS);

    let nested = |n: usize| asked(&format!(r#""a":{}{}"#, "[".repeat(n), "]".repeat(n)));
    assert_eq!(nested(ATTRIBUTE_LEVELS), Ok(1));
    refused(nested(ATTRIBUTE_LEVELS + 1), LIMIT, "levels");
}

/// U+0000 is no character of ASPIS's (ADR 0062, rule 4), wherever it is
/// written. A backslash before `u0000` is another text.
#[test]
fn no_string_holds_nul() {
    refused(asked(r#""a":"x\u0000""#), SHAPE, "a value");
    refused(asked(r#""a":["\\\u0000"]"#), SHAPE, "after a backslash");
    refused(evaluate(&parts().with(r#","\u0000":1"#)), SHAPE, "a name");
    assert_eq!(asked(r#""a":"\\u0000""#), Ok(1));
    assert_eq!(asked(r#""a":"\u00001""#).err(), SHAPE);
    assert_eq!(asked(r#""a":"\u0001\"\\""#), Ok(1));
}

#[test]
fn an_attributes_name_is_a_members() {
    for name in ["@parent", "@type", "Size", "a-b", "", "a b", "é"] {
        refused(asked(&format!(r#""{name}":true"#)), SHAPE, name);
    }
    assert_eq!(asked(r#""a_b1":true"#), Ok(1));
    let mut p = parts();
    p.resource = p.resource.replace("{}", "[]");
    refused(evaluate(&p.text()), SHAPE, "properties");
    refused(asked(r#""@parents":{}"#), SHAPE, "parents");
    refused(asked(r#""@parents":[1]"#), SHAPE, "a parent");
}

/// No request takes more than a panic-free refusal, wherever it is cut or
/// changed.
#[test]
fn a_damaged_request_is_refused_or_read() {
    let scopes = ["aspis.file/1/@read", "openid"];
    let r = With(
        |w: &mut Attributes| {
            w.string("title", "a\"\u{1}é");
            w.enumeration("form", EnumValue::Known("round"));
            w.enumeration("shape", EnumValue::Unknown(7));
        },
        parents(2),
    );
    let mut buf = buffer();
    let ann = Principal(id(ANN));
    let text = authzen::evaluate(&mut buf, ann, &full(&scopes), READ, &r).unwrap();
    let all = |text: &str| {
        let _ = evaluate(text);
        let _ = evaluations(text);
        let _ = search_subject(text);
        let _ = search_action(text);
    };
    for at in (0..text.len()).filter(|at| text.is_char_boundary(*at)) {
        refused(evaluate(&text[..at]), SYNTAX, "a part");
        for other in ["", "\"", "{", "}", "[", "]", ",", ":", "\\", "0", "\0"] {
            let next = text[at..].chars().next().unwrap().len_utf8();
            all(&format!("{}{other}{}", &text[..at], &text[at + next..]));
        }
    }
}
