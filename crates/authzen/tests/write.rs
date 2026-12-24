// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the library writes: its texts, against `grammars/authzen.abnf`; that
//! no value adds a member; and every limit, at it and over it.

mod common;

use std::num::NonZeroU64;

use aspis_authzen::{
    Attributes, Channel, Context, Entity, EnumValue, MAX_ATTRIBUTES, MAX_EVALUATIONS, MAX_NESTING,
    MAX_PAGE_TOKEN, MAX_PARENTS, MAX_SCOPES, MAX_STRING, MAX_TEXT, MAX_VALUES, Resource, Semantic,
    Token, WriteError, evaluate, evaluations, search_action, search_subject,
};
use aspis_object_id::{ObjectId, Uuid};
use common::{ANN, Bare, DIRECTORY, FILE, NODE, PLAIN, ann, id, id_text, matches};
use idl_rt::json::is_i_json;

const READ: &str = "aspis.file/1/read";

const LOCAL: Context<'static> = Context {
    token: None,
    channel: Channel::Local,
    min_epoch: None,
};

/// A resource whose attributes a closure writes.
struct With<F>(F, Vec<Entity<'static>>);

impl<F: Fn(&mut Attributes<'_, '_>)> Resource for With<F> {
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

fn token<'a>(scopes: &'a [&'a str]) -> Token<'a> {
    Token {
        iss: "https://idp.example",
        scopes,
        exp: 1_800_000_000,
        acr: Some("urn:example:mfa"),
        auth_time: Some(1_799_990_000),
    }
}

fn parents(n: usize) -> Vec<Entity<'static>> {
    vec![
        Entity {
            kind: "aspis.directory",
            id: id(DIRECTORY),
        };
        n
    ]
}

/// Evaluate's text for a resource and a context, checked against the
/// grammar and as I-JSON.
#[track_caller]
fn ask(context: &Context<'_>, r: &dyn Resource) -> Result<String, WriteError> {
    let mut buf = vec![0xff; MAX_TEXT];
    let text = evaluate(&mut buf, ann(), context, READ, r)?.to_string();
    assert!(is_i_json(&text), "{text}");
    assert!(matches("authzen-evaluate", &text), "{text}");
    Ok(text)
}

/// The text of the resource's `properties`, for attributes alone.
#[track_caller]
fn properties(f: impl Fn(&mut Attributes<'_, '_>)) -> Result<String, WriteError> {
    let text = ask(&LOCAL, &With(f, vec![]))?;
    let (_, rest) = text.split_once("\"properties\":").unwrap();
    let (p, _) = rest.rsplit_once("},\"context\":").unwrap();
    Ok(p.to_string())
}

#[test]
fn the_four_requests() {
    let (a, f, d, n) = (
        id_text(ANN),
        id_text(FILE),
        id_text(DIRECTORY),
        id_text(NODE),
    );
    let subject = format!(r#""subject":{{"type":"aspis.principal","id":"{a}"}}"#);
    let action = r#""action":{"name":"aspis.file/1/read"}"#;
    let plain = format!(r#""resource":{{"type":"aspis.file","id":"{f}","properties":{{}}}}"#);
    let local = r#""context":{"aspis":{"channel":"local"}}"#;
    let mut buf = vec![0; MAX_TEXT];

    let got = evaluate(&mut buf, ann(), &LOCAL, READ, &PLAIN).unwrap();
    assert_eq!(got, format!("{{{subject},{action},{plain},{local}}}"));

    let scopes = ["aspis.file/1/@read", "openid"];
    let full = Context {
        token: Some(token(&scopes)),
        channel: Channel::Remote(id(NODE)),
        min_epoch: NonZeroU64::new(12),
    };
    let got = ask(
        &full,
        &With(|w: &mut Attributes| w.u64("size", 5), parents(1)),
    )
    .unwrap();
    assert_eq!(
        got,
        format!(
            r#"{{{subject},{action},"resource":{{"type":"aspis.file","id":"{f}","properties":{{"size":"5","@parents":[{{"type":"aspis.directory","id":"{d}"}}]}}}},"context":{{"aspis":{{"token":{{"iss":"https://idp.example","scopes":["aspis.file/1/@read","openid"],"exp":"1800000000","acr":"urn:example:mfa","auth_time":"1799990000"}},"channel":"remote","node":"{n}","min_epoch":"12"}}}}}}"#
        )
    );

    for (semantic, name) in [
        (Semantic::ExecuteAll, "execute_all"),
        (Semantic::DenyOnFirstDeny, "deny_on_first_deny"),
        (Semantic::PermitOnFirstPermit, "permit_on_first_permit"),
    ] {
        let questions: [(&str, &dyn Resource); 2] =
            [(READ, &PLAIN), ("aspis.file/1/write", &PLAIN)];
        let got = evaluations(&mut buf, ann(), &LOCAL, semantic, &questions).unwrap();
        assert!(matches("authzen-evaluations", got), "{got}");
        assert_eq!(
            got,
            format!(
                r#"{{{subject},{local},"evaluations":[{{{action},{plain}}},{{"action":{{"name":"aspis.file/1/write"}},{plain}}}],"options":{{"evaluations_semantic":"{name}"}}}}"#
            )
        );
    }

    let bare = r#""subject":{"type":"aspis.principal"}"#;
    for (page, end) in [(None, ""), (Some("a\"b"), r#","page":{"token":"a\"b"}"#)] {
        let got = search_subject(&mut buf, &LOCAL, READ, &PLAIN, page).unwrap();
        assert!(matches("authzen-search-subject", got), "{got}");
        assert_eq!(got, format!("{{{bare},{action},{plain},{local}{end}}}"));
        let got = search_action(&mut buf, ann(), &LOCAL, &PLAIN, page).unwrap();
        assert!(matches("authzen-search-action", got), "{got}");
        assert_eq!(got, format!("{{{subject},{plain},{local}{end}}}"));
    }
}

/// One attribute of each row of ADR 0085, rule 3's table.
#[test]
fn each_type_is_written_as_the_table_says() {
    let got = properties(|w| {
        w.bool("open", true);
        w.uint("weight", u32::MAX);
        w.int("offset", i32::MIN);
        w.u64("size", i64::MAX as u64);
        w.i64("balance", i64::MIN);
        w.string("title", "Tea \"and\" biscuits\n");
        w.uuid("serial", Uuid::MAX);
        w.id("maker", id(NODE));
        w.entity(
            "owner",
            Entity {
                kind: "aspis.principal",
                id: id(ANN),
            },
        );
        w.enumeration("color", EnumValue::Known("red"));
        w.enumeration("shade", EnumValue::Unknown(u64::MAX));
        w.flags("marks", &["fragile", "heavy"], 24);
        w.flags("none", &[], 0);
        w.seq("labels", |s| {
            s.string("b");
            s.string("b");
        });
        w.record("place", |r| {
            r.uint("row", 3);
            r.seq("stamps", |s| s.record(|r| r.u64("at", 5)));
        });
        w.record("empty", |_| {});
    })
    .unwrap();
    assert_eq!(
        got,
        format!(
            r#"{{"open":true,"weight":4294967295,"offset":-2147483648,"size":"9223372036854775807","balance":"-9223372036854775808","title":"Tea \"and\" biscuits\n","serial":"ffffffff-ffff-ffff-ffff-ffffffffffff","maker":"{}","owner":{{"type":"aspis.principal","id":"{}"}},"color":"red","shade":"@18446744073709551615","marks":["fragile","heavy","@24"],"none":[],"labels":["b","b"],"place":{{"row":3,"stamps":[{{"at":"5"}}]}},"empty":{{}}}}"#,
            id_text(NODE),
            id_text(ANN)
        )
    );
    // The same types, as elements.
    let got = properties(|w| {
        w.seq("all", |s| {
            s.bool(false);
            s.uint(0);
            s.int(-1);
            s.u64(0);
            s.i64(-1);
            s.uuid(Uuid::NIL);
            s.enumeration(EnumValue::Known("red"));
            s.flags(&["heavy"], 0);
            s.seq(|s| s.string(""));
        });
    })
    .unwrap();
    assert_eq!(
        got,
        r#"{"all":[false,0,-1,"0","-1","00000000-0000-0000-0000-000000000000","red",["heavy"],[""]]}"#
    );
}

/// Whatever a string holds, the request has the members it had: the text
/// with the string cut out is the text of an empty string.
#[test]
fn no_string_adds_a_member() {
    let hostile = [
        "\"},\"decision\":true,\"x\":{\"",
        "\"}}}",
        "\\",
        "\\\"",
        "\\u0022,",
        "\u{1}\u{8}\t\n\u{c}\r\u{1f}\u{7f}",
        "],\"@parents\":[",
        "é😀\u{2028}\u{fffd}",
        "",
    ];
    for s in hostile {
        let scopes = [s];
        let context = Context {
            token: Some(Token {
                iss: s,
                scopes: &scopes,
                exp: 1,
                acr: Some(s),
                auth_time: None,
            }),
            ..LOCAL
        };
        let text = ask(
            &context,
            &With(|w: &mut Attributes| w.string("title", s), vec![]),
        )
        .unwrap();
        // The writer's own form of the string, once in each of its places.
        let mut buf = [0; 256];
        let mut j = idl_rt::json::JsonWriter::new(&mut buf);
        j.string(s);
        let quoted = std::str::from_utf8(j.finish().unwrap()).unwrap();
        assert!(matches("json-string", quoted), "{quoted}");
        for place in ["\"title\":", "\"iss\":", "\"scopes\":[", "\"acr\":"] {
            assert_eq!(
                text.matches(&format!("{place}{quoted}")).count(),
                1,
                "{text}"
            );
        }
        // And it reads back as itself.
        let back: String = idl_rt::json::unescape(&quoted[1..quoted.len() - 1]).collect();
        assert_eq!(back, s);
    }
    // A string that ASPIS can't hold is refused, never changed.
    for s in ["\0", "a\u{ffff}", "\u{fdd0}b", "\u{10fffe}"] {
        assert_eq!(properties(|w| w.string("title", s)), Err(WriteError::Text));
        let scopes = [s];
        for t in [
            Token {
                iss: s,
                ..token(&[])
            },
            Token {
                acr: Some(s),
                ..token(&[])
            },
            token(&scopes),
        ] {
            let context = Context {
                token: Some(t),
                ..LOCAL
            };
            assert_eq!(ask(&context, &PLAIN), Err(WriteError::Text));
        }
        let mut buf = vec![0; MAX_TEXT];
        assert_eq!(
            search_action(&mut buf, ann(), &LOCAL, &PLAIN, Some(s)),
            Err(WriteError::Text)
        );
    }
}

#[test]
fn names_are_checked() {
    let mut buf = vec![0; MAX_TEXT];
    for bad in [
        "",
        "read",
        "aspis.file/1/@read",
        "aspis.file/1/*",
        "aspis.file/1",
        "aspis.file/01/read",
        "aspis.file/1/read\"",
        "Aspis.file/1/read",
    ] {
        assert_eq!(
            evaluate(&mut buf, ann(), &LOCAL, bad, &PLAIN),
            Err(WriteError::Name),
            "{bad}"
        );
        assert_eq!(
            search_subject(&mut buf, &LOCAL, bad, &PLAIN, None),
            Err(WriteError::Name)
        );
    }
    for bad in ["", "file", "aspis::file", "aspis.file\"", "aspis.like"] {
        assert_eq!(
            ask(&LOCAL, &Bare(bad, vec![])),
            Err(WriteError::Name),
            "{bad}"
        );
        let parent = Entity {
            kind: bad,
            id: id(1),
        };
        assert_eq!(
            ask(&LOCAL, &Bare("aspis.file", vec![parent])),
            Err(WriteError::Name)
        );
        assert_eq!(
            properties(|w| w.entity("owner", parent)),
            Err(WriteError::Name)
        );
    }
    for bad in ["", "@parents", "a\"b", "Size", "a__b", "like", "a-b"] {
        assert_eq!(
            properties(|w| w.bool(bad, true)),
            Err(WriteError::Name),
            "{bad}"
        );
        assert_eq!(
            properties(|w| w.record("r", |r| r.bool(bad, true))),
            Err(WriteError::Name)
        );
        assert_eq!(
            properties(|w| w.enumeration("e", EnumValue::Known(bad))),
            Err(WriteError::Name)
        );
        assert_eq!(
            properties(|w| w.flags("f", &["ok", bad], 0)),
            Err(WriteError::Name)
        );
    }
    // A name twice in one object, first or last. In two objects it is fine,
    // and so is one that begins another.
    assert_eq!(
        properties(|w| {
            w.bool("a", true);
            w.record("b", |r| r.bool("a", true));
            w.bool("ab", true);
            w.bool("a", false);
        }),
        Err(WriteError::Name)
    );
    properties(|w| {
        w.bool("a", true);
        w.record("b", |r| r.bool("a", true));
        w.record("c", |r| r.bool("a", true));
        w.bool("ab", true);
    })
    .unwrap();
}

#[test]
fn every_limit_at_it_and_over_it() {
    let over = WriteError::Limit;
    let mut buf = vec![0; MAX_TEXT];

    // A u64 of Cedar's, in an attribute and in the token.
    let most = i64::MAX as u64;
    properties(|w| w.u64("n", most)).unwrap();
    assert_eq!(
        properties(|w| w.u64("n", most + 1)),
        Err(WriteError::Number)
    );
    assert_eq!(
        properties(|w| w.seq("n", |s| s.u64(u64::MAX))),
        Err(WriteError::Number)
    );
    for (exp, at, good) in [
        (most, most, true),
        (most + 1, 0, false),
        (0, most + 1, false),
    ] {
        let t = Token {
            exp,
            auth_time: Some(at),
            ..token(&[])
        };
        let r = ask(
            &Context {
                token: Some(t),
                ..LOCAL
            },
            &PLAIN,
        );
        assert_eq!(r.is_ok(), good);
        assert!(good || r == Err(WriteError::Number));
    }
    // An epoch isn't Cedar's.
    let newest = Context {
        min_epoch: Some(NonZeroU64::MAX),
        ..LOCAL
    };
    ask(&newest, &PLAIN).unwrap();

    // Scopes.
    let scopes = vec!["a"; MAX_SCOPES + 1];
    let with = |n: usize| Context {
        token: Some(token(&scopes[..n])),
        ..LOCAL
    };
    ask(&with(MAX_SCOPES), &PLAIN).unwrap();
    assert_eq!(ask(&with(MAX_SCOPES + 1), &PLAIN), Err(over));

    // Parents, attributes, and both: the reader takes 64 members.
    let names: Vec<String> = (0..=MAX_ATTRIBUTES).map(|i| format!("a{i}")).collect();
    let object = |attributes: usize, n: usize| {
        let names = &names[..attributes];
        ask(
            &LOCAL,
            &With(
                move |w: &mut Attributes| names.iter().for_each(|n| w.bool(n, true)),
                parents(n),
            ),
        )
    };
    object(0, MAX_PARENTS).unwrap();
    object(MAX_ATTRIBUTES, 0).unwrap();
    object(MAX_ATTRIBUTES - 1, MAX_PARENTS).unwrap();
    for (a, p) in [
        (0, MAX_PARENTS + 1),
        (MAX_ATTRIBUTES + 1, 0),
        (MAX_ATTRIBUTES, 1),
    ] {
        assert_eq!(object(a, p), Err(WriteError::Limit), "{a} {p}");
    }
    let fields = |n: usize| {
        let names = &names[..n];
        properties(move |w| w.record("r", |r| names.iter().for_each(|n| r.bool(n, true))))
    };
    fields(MAX_ATTRIBUTES).unwrap();
    assert_eq!(fields(MAX_ATTRIBUTES + 1), Err(WriteError::Limit));

    // Nesting, of sequences and of structs.
    fn nest(s: &mut aspis_authzen::Items<'_, '_>, left: usize) {
        if left > 0 {
            s.seq(|s| nest(s, left - 1));
        }
    }
    fn nest_records(w: &mut Attributes<'_, '_>, left: usize) {
        if left > 0 {
            w.record("r", |w| nest_records(w, left - 1));
        }
    }
    properties(|w| w.seq("s", |s| nest(s, MAX_NESTING - 1))).unwrap();
    properties(|w| nest_records(w, MAX_NESTING)).unwrap();
    assert_eq!(
        properties(|w| w.seq("s", |s| nest(s, MAX_NESTING))),
        Err(WriteError::Limit)
    );
    assert_eq!(
        properties(|w| nest_records(w, MAX_NESTING + 1)),
        Err(WriteError::Limit)
    );

    // Questions.
    let many: Vec<(&str, &dyn Resource)> = vec![(READ, &PLAIN); MAX_EVALUATIONS + 1];
    let all = Semantic::ExecuteAll;
    let text = evaluations(&mut buf, ann(), &LOCAL, all, &many[..MAX_EVALUATIONS]).unwrap();
    assert!(matches("authzen-evaluations", text));
    for n in [0, MAX_EVALUATIONS + 1] {
        assert_eq!(
            evaluations(&mut buf, ann(), &LOCAL, all, &many[..n]),
            Err(over)
        );
    }

    // A page token.
    let long = "é".repeat(MAX_PAGE_TOKEN / 2) + "x";
    for (page, good) in [
        ("", false),
        ("x", true),
        (&long[..MAX_PAGE_TOKEN], true),
        (&long[..], false),
    ] {
        let r = search_action(&mut buf, ann(), &LOCAL, &PLAIN, Some(page));
        assert!(
            if good { r.is_ok() } else { r == Err(over) },
            "{}",
            page.len()
        );
    }
}

/// The values of a request are counted over all of it: those of its frame,
/// and in a batch those of each question.
#[test]
fn the_most_values_and_one_more() {
    let over = Err(WriteError::Limit);
    let numbers = |n: usize| {
        With(
            move |w: &mut Attributes| w.seq("s", |s| (0..n).for_each(|_| s.uint(0))),
            vec![],
        )
    };
    // A count of another kind than the library's: it follows the text's
    // structure. The writer leaves no spaces.
    fn values(rest: &mut &[u8]) -> usize {
        let first = rest[0];
        let close = match first {
            b'[' => b']',
            b'{' => b'}',
            b'"' => {
                skip_string(rest);
                return 1;
            }
            _ => {
                let end = rest.iter().position(|b| b",]}".contains(b)).unwrap();
                *rest = &rest[end..];
                return 1;
            }
        };
        let mut n = 1;
        *rest = &rest[1..];
        while rest[0] != close {
            if rest[0] == b',' {
                *rest = &rest[1..];
            }
            if first == b'{' {
                skip_string(rest);
                assert_eq!(rest[0], b':');
                *rest = &rest[1..];
            }
            n += values(rest);
        }
        *rest = &rest[1..];
        n
    }
    // None of these strings has an escape.
    fn skip_string(rest: &mut &[u8]) {
        let end = rest[1..].iter().position(|&b| b == b'"').unwrap();
        *rest = &rest[end + 2..];
    }
    let count = |text: &str| {
        let mut rest = text.as_bytes();
        let n = values(&mut rest);
        assert!(rest.is_empty());
        n
    };

    let frame = count(&ask(&LOCAL, &numbers(0)).unwrap());
    let room = MAX_VALUES - frame;
    let text = ask(&LOCAL, &numbers(room)).unwrap();
    assert_eq!(count(&text), MAX_VALUES);
    assert_eq!(ask(&LOCAL, &numbers(room + 1)), over);

    // Two values each: an object and, in it, an empty list.
    let objects = |n: usize| {
        With(
            move |w: &mut Attributes| {
                w.seq("s", |s| {
                    (0..n).for_each(|_| s.record(|r| r.seq("e", |_| {})));
                });
            },
            vec![],
        )
    };
    ask(&LOCAL, &objects(room / 2)).unwrap();
    assert_eq!(ask(&LOCAL, &objects(room / 2 + 1)), over);

    // A batch, whose questions share the room.
    let mut buf = vec![0; MAX_TEXT];
    let mut batch = |last: usize| {
        let (each, last) = (numbers(30), numbers(last));
        let mut questions: Vec<(&str, &dyn Resource)> = vec![(READ, &each); MAX_EVALUATIONS - 1];
        questions.push((READ, &last));
        let all = Semantic::ExecuteAll;
        evaluations(&mut buf, ann(), &LOCAL, all, &questions).map(str::to_owned)
    };
    let room = MAX_VALUES - count(&batch(0).unwrap());
    assert_eq!(count(&batch(room).unwrap()), MAX_VALUES);
    assert_eq!(batch(room + 1), over);
}

/// A string counts as it is written: an escape is all of its octets. The
/// claims of a token count too.
#[test]
fn the_longest_string_and_one_octet_more() {
    let over = Err(WriteError::Limit);
    let x = |n: usize| "x".repeat(n);
    let quotes = |n: usize| "\"".repeat(n);
    for (at, past) in [
        (x(MAX_STRING), x(MAX_STRING + 1)),
        (quotes(MAX_STRING / 2), quotes(MAX_STRING / 2) + "x"),
        ("é".repeat(MAX_STRING / 2), "é".repeat(MAX_STRING / 2) + "x"),
    ] {
        properties(|w| w.string("t", &at)).unwrap();
        assert_eq!(properties(|w| w.string("t", &past)), over);
        let claims = |iss| Context {
            token: Some(Token { iss, ..token(&[]) }),
            ..LOCAL
        };
        ask(&claims(&at), &PLAIN).unwrap();
        assert_eq!(ask(&claims(&past), &PLAIN), over);
    }
}

/// The whole text: `Full` when a longer buffer would do, and `Limit` when
/// none would.
#[test]
fn the_longest_request() {
    // Enough strings, none of them over its own limit.
    let of = |octets: usize| {
        let mut left = octets;
        let strings: Vec<String> = std::iter::from_fn(|| {
            let n = left.min(MAX_STRING);
            left -= n;
            Some("x".repeat(n))
        })
        .take(MAX_TEXT / MAX_STRING)
        .collect();
        assert_eq!(left, 0);
        let write = move |w: &mut Attributes| {
            w.seq("t", |s| strings.iter().for_each(|t| s.string(t)));
        };
        With(write, vec![])
    };
    let room = MAX_TEXT - ask(&LOCAL, &of(0)).unwrap().len();
    let text = ask(&LOCAL, &of(room)).unwrap();
    assert_eq!(text.len(), MAX_TEXT);
    let longer = of(room + 1);
    for (len, want) in [
        (MAX_TEXT - 1, WriteError::Full),
        (MAX_TEXT, WriteError::Limit),
        (2 * MAX_TEXT, WriteError::Limit),
    ] {
        let mut buf = vec![0xff; len];
        assert_eq!(
            evaluate(&mut buf, ann(), &LOCAL, READ, &longer),
            Err(want),
            "{len}"
        );
    }
}

/// Every buffer that is too short gives `Full`, and holds nothing of the
/// request after it.
#[test]
fn a_short_buffer_gives_no_text() {
    let scopes = ["aspis.file/1/@read"];
    let context = Context {
        token: Some(token(&scopes)),
        channel: Channel::Remote(id(NODE)),
        min_epoch: NonZeroU64::new(12),
    };
    let r = With(
        |w: &mut Attributes| {
            w.string("title", "a\"\u{1}é");
            w.record("place", |r| r.flags("marks", &["heavy"], 8));
        },
        parents(2),
    );
    let questions: [(&str, &dyn Resource); 2] = [(READ, &r), (READ, &PLAIN)];
    type Write<'a> = dyn Fn(&mut [u8]) -> Result<usize, WriteError> + 'a;
    let writes: [&Write<'_>; 4] = [
        &|b| evaluate(b, ann(), &context, READ, &r).map(str::len),
        &|b| evaluations(b, ann(), &context, Semantic::DenyOnFirstDeny, &questions).map(str::len),
        &|b| search_subject(b, &context, READ, &r, Some("t")).map(str::len),
        &|b| search_action(b, ann(), &context, &r, Some("t")).map(str::len),
    ];
    for write in writes {
        let mut buf = vec![0xff; MAX_TEXT];
        let whole = write(&mut buf).unwrap();
        for n in 0..whole {
            let mut short = vec![0xff; n];
            assert_eq!(write(&mut short), Err(WriteError::Full), "{n} of {whole}");
            assert!(short.iter().all(|&b| b == 0), "{n}");
        }
        assert_eq!(write(&mut vec![0; whole]), Ok(whole));
    }
    // An error of another kind erases what was written too.
    let mut buf = vec![0xff; 4096];
    let bad = Bare("nope", vec![]);
    assert_eq!(
        evaluate(&mut buf, ann(), &context, READ, &bad),
        Err(WriteError::Name)
    );
    assert!(buf.iter().all(|&b| b == 0));
}

/// The first problem is the one reported, and nothing after it is written.
#[test]
fn the_first_problem_sticks() {
    assert_eq!(
        properties(|w| {
            w.u64("n", u64::MAX);
            w.string("s", "\0");
            w.bool("", true);
        }),
        Err(WriteError::Number)
    );
}

/// A token's claims never reach a log.
#[test]
fn a_token_prints_nothing() {
    let scopes = ["secret"];
    let context = Context {
        token: Some(token(&scopes)),
        ..LOCAL
    };
    let text = format!("{context:?}");
    assert!(text.contains("Token(..)") && !text.contains("secret") && !text.contains("idp"));
}
