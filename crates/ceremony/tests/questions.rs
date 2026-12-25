// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the ceremony asks, and which answers count.

mod common;

use aspis_ceremony::{
    disk::{Area, Body, Disk, RecoveryKey, SECTOR, digest, write},
    ids::{IDS, Ids, Place},
    questions::{
        Before, Fate, KeyState, Look, Number, Outcome, Outside, Plan, Purpose, Question, Row, Said,
        Standing, Stop, Time, Vouched, Why, Wrong, ask, without_time,
    },
    types,
    world::Network,
};
use aspis_object_id::{Class, Counter, ObjectId, Uuid, authority};
use aspis_time::Date;
use aspis_x509::{RealmDomain, UnixTime};
use common::{MemDisk, ids, key, node};
use idl_rt::view::{Bytes, Str};

/// 2027-01-01, midnight.
const NOW: i64 = 1_798_761_600;
const REALM: &str = "realm.test";
const EVERY: [Number; 8] = [
    Number::Session,
    Number::Name,
    Number::Time,
    Number::Administrator,
    Number::PolicyNumber,
    Number::Leftovers,
    Number::RootFile,
    Number::Before,
];

fn other_node() -> Uuid {
    authority::node(&key("spare").public().to_bytes())
}

fn date(seconds: i64) -> Date {
    Date::new(seconds, 0).unwrap()
}

fn row(row: u8, state: KeyState, purpose: Option<Purpose>) -> Row {
    Row {
        row,
        state,
        key: purpose.is_some().then(|| ids().rpc_ca),
        purpose,
    }
}

/// The node's operational key, in row 0.
fn own() -> Row {
    row(0, KeyState::LIVE, Some(Purpose::OPERATIONAL))
}

/// A new node, with nothing left over.
fn look(rows: &[Row]) -> Look<'_> {
    Look {
        node: node(),
        former: None,
        standing: Standing::NoRealm,
        bound: None,
        trusted: false,
        rows,
        root_file: None,
        recovery_key: None,
        said: Said::NotAsked,
    }
}

/// What a person answers, without the facts.
#[derive(Clone)]
struct Person {
    kind: types::SessionKind,
    domain: String,
    again: String,
    earliest: i64,
    latest: i64,
    offset: i64,
    name: String,
    yes: bool,
    was: bool,
    authority: Option<Uuid>,
}

impl Person {
    fn new() -> Self {
        Self {
            kind: types::SessionKind::Found,
            domain: REALM.into(),
            again: REALM.into(),
            earliest: NOW,
            latest: NOW + 600,
            offset: 0,
            name: "test-administrator".into(),
            yes: true,
            was: false,
            authority: None,
        }
    }

    /// Answers these questions beside what is answered already.
    fn answer<'a>(&'a self, asked: &'a [Question], answers: &mut types::Answers<'a>) {
        for question in asked {
            let facts = Bytes::Borrowed(&question.facts[..]);
            match question.number {
                Number::Session => {
                    answers.session = Some(types::SessionAnswer {
                        facts,
                        kind: self.kind,
                    });
                }
                Number::Name => {
                    answers.name = Some(types::NameAnswer {
                        facts,
                        domain: Str::Borrowed(&self.domain),
                        again: Str::Borrowed(&self.again),
                    });
                }
                Number::Time => {
                    let date = |seconds| types::Date { seconds, nanos: 0 };
                    answers.time = Some(types::TimeAnswer {
                        facts,
                        earliest: date(self.earliest),
                        latest: date(self.latest),
                        offset_s: self.offset,
                        go_back: false,
                    });
                }
                Number::Administrator => {
                    answers.administrator = Some(types::AdministratorAnswer {
                        facts,
                        name: Str::Borrowed(&self.name),
                    });
                }
                Number::PolicyNumber => {
                    answers.number = Some(types::NumberAnswer {
                        facts,
                        number: types::PolicyNumber::Documentation,
                    });
                }
                Number::Leftovers => {
                    answers.leftovers = Some(types::LeftoversAnswer {
                        facts,
                        yes: self.yes,
                    });
                }
                Number::RootFile => {
                    answers.file = Some(types::FileAnswer {
                        facts,
                        yes: self.yes,
                    });
                }
                Number::Before => {
                    answers.before = Some(types::BeforeAnswer {
                        facts,
                        was: self.was,
                        authority: self.authority.map(|a| a.octets()),
                    });
                }
            }
        }
    }
}

fn nothing() -> types::Answers<'static> {
    types::Answers {
        session: None,
        name: None,
        time: None,
        administrator: None,
        number: None,
        leftovers: None,
        file: None,
        before: None,
    }
}

fn open(look: &Look<'_>, answers: Option<&types::Answers<'_>>) -> Vec<Question> {
    match ask(look, answers).unwrap() {
        Outcome::Open(questions) => {
            assert!(!questions.is_empty());
            questions
        }
        Outcome::Ready(plan) => panic!("nothing is asked: {plan:?}"),
    }
}

fn ready(look: &Look<'_>, answers: &types::Answers<'_>) -> Plan {
    match ask(look, Some(answers)).unwrap() {
        Outcome::Ready(plan) => plan,
        Outcome::Open(questions) => panic!("still asked: {questions:?}"),
    }
}

fn numbers(questions: &[Question]) -> Vec<Number> {
    questions.iter().map(|q| q.number).collect()
}

/// Asks and answers until nothing is asked, and hands the answers and every
/// question that came to `then`.
fn answered<T>(
    look: &Look<'_>,
    person: &Person,
    then: impl FnOnce(&types::Answers<'_>, Vec<Number>) -> T,
) -> T {
    let first = open(look, None);
    assert!(first.iter().all(|q| q.why == Why::Missing));
    let mut answers = nothing();
    person.answer(&first, &mut answers);
    let second = match ask(look, Some(&answers)).unwrap() {
        Outcome::Ready(_) => Vec::new(),
        Outcome::Open(questions) => questions,
    };
    person.answer(&second, &mut answers);
    let mut asked = [numbers(&first), numbers(&second)].concat();
    asked.sort();
    then(&answers, asked)
}

/// Why question `number` is open for this person's answer.
#[track_caller]
fn why(look: &Look<'_>, person: &Person, number: Number) -> Why {
    answered(look, person, |answers, _| {
        let questions = open(look, Some(answers));
        let found = questions.iter().find(|q| q.number == number);
        found.expect("it is asked").why
    })
}

fn founding(look: &Look<'_>, person: &Person) -> aspis_ceremony::questions::Founding {
    answered(look, person, |answers, _| match ready(look, answers) {
        Plan::Found(founding) => founding,
        Plan::Crl(_) => panic!("a realm is founded"),
    })
}

// ---- Which questions are asked -------------------------------------------

#[test]
fn a_new_node_is_asked_five_questions() {
    let rows = [own()];
    let look = look(&rows);
    // Two name the realm, and wait for its name.
    let first = [Number::Session, Number::Name, Number::Time];
    assert_eq!(numbers(&open(&look, None)), first);
    answered(&look, &Person::new(), |answers, asked| {
        assert_eq!(asked, EVERY[..5]);
        let Plan::Found(founding) = ready(&look, answers) else {
            panic!("a realm is founded");
        };
        assert_eq!(founding.domain.as_str(), REALM);
        assert_eq!(founding.administrator, "test-administrator");
        assert_eq!(founding.number, types::PolicyNumber::Documentation);
        assert_eq!(founding.leftovers, []);
        assert!(!founding.replaces_saved);
        assert_eq!(founding.before, None);
        // The answers reach the disk and come back.
        let body = Body::of_answers(answers).unwrap();
        assert_eq!(body.as_answers().as_ref(), Some(answers));
    });
}

#[test]
fn a_node_with_a_name_is_asked_all_at_once() {
    let rows = [own()];
    let look = Look {
        bound: Some(RealmDomain::parse(REALM).unwrap()),
        ..look(&rows)
    };
    assert_eq!(numbers(&open(&look, None)), EVERY[..5]);
}

#[test]
fn every_question_can_come() {
    let rows = [own(), row(2, KeyState::LIVE, Some(Purpose::TREE))];
    let former = other_node();
    let look = Look {
        former: Some(former),
        standing: Standing::NotKnown,
        root_file: Some([7; 32]),
        ..look(&rows)
    };
    answered(&look, &Person::new(), |_, asked| assert_eq!(asked, EVERY));
    let found = founding(&look, &Person::new());
    assert_eq!(found.leftovers, rows[1..]);
    assert!(found.replaces_saved);
    assert_eq!(found.before, Some(Before::Never));
    let person = Person {
        was: true,
        authority: Some(former),
        ..Person::new()
    };
    let found = founding(&look, &person);
    assert_eq!(found.before, Some(Before::Under(former)));
}

#[test]
fn a_realm_that_is_there_gets_a_new_list_and_nothing_else() {
    // Not even a full table, or a file on the disk, matters then.
    let rows: Vec<_> = (0..8).map(|n| row(n, KeyState::UNKNOWN, None)).collect();
    let look = Look {
        standing: Standing::Realm(ids().realm),
        root_file: Some([7; 32]),
        ..look(&rows)
    };
    let person = Person {
        kind: types::SessionKind::Crl,
        ..Person::new()
    };
    answered(&look, &person, |answers, asked| {
        assert_eq!(asked, [Number::Session, Number::Time]);
        assert!(matches!(ready(&look, answers), Plan::Crl(_)));
    });
    // Nobody can found a second realm, or make a list for none.
    let session = Why::Wrong(Wrong::Session);
    assert_eq!(why(&look, &Person::new(), Number::Session), session);
    let rows = [own()];
    for standing in [Standing::NoRealm, Standing::NotKnown] {
        let look = Look {
            standing,
            ..self::look(&rows)
        };
        assert_eq!(why(&look, &person, Number::Session), session);
    }
}

/// Somebody moved a realm's root key elsewhere, and its recovery key is still
/// here. A new one would write over it, and then nobody opens the first.
#[test]
fn a_recovery_key_alone_is_asked_about() {
    let mut disk = MemDisk::new();
    let rows = [own()];
    let seen = |disk: &mut MemDisk| Look {
        root_file: digest(disk, Area::RootFile).unwrap(),
        recovery_key: digest(disk, Area::RecoveryKey).unwrap(),
        ..look(&rows)
    };
    // A TEST key.
    let kept = RecoveryKey::copied(&[0x3c; 32]).unwrap();
    let kept = Body::of_recovery_key(&kept).unwrap();
    write(&mut disk, Area::RootFile, &Body::of_file(b"a file")).unwrap();
    write(&mut disk, Area::RecoveryKey, &kept).unwrap();
    let both = seen(&mut disk);
    let file = Area::RootFile;
    let zeros = vec![0; file.sectors() as usize * SECTOR];
    disk.write(file.first(), &zeros).unwrap();
    let alone = seen(&mut disk);
    assert!(alone.root_file.is_none() && alone.recovery_key.is_some());

    let person = Person::new();
    let no = Person {
        yes: false,
        ..Person::new()
    };
    for look in [&both, &alone] {
        assert!(numbers(&open(look, None)).contains(&Number::RootFile));
        assert_eq!(why(look, &no, Number::RootFile), Why::Wrong(Wrong::No));
        assert!(founding(look, &person).replaces_saved);
    }
    // A yes for both isn't one for what is there now.
    answered(&both, &person, |answers, _| {
        let questions = open(&alone, Some(answers));
        assert_eq!(numbers(&questions), [Number::RootFile]);
        assert_eq!(questions[0].why, Why::OtherFacts);
    });
    let sector = [0; SECTOR];
    disk.write(Area::RecoveryKey.first(), &sector).unwrap();
    let empty = seen(&mut disk);
    assert!(!numbers(&open(&empty, None)).contains(&Number::RootFile));
    assert!(!founding(&empty, &person).replaces_saved);
}

// ---- What a person reads -------------------------------------------------

/// The text of question `number` for what was found.
fn text(look: &Look<'_>, number: Number) -> String {
    let questions = open(look, None);
    let question = questions.iter().find(|q| q.number == number);
    let text = question.expect("it is asked").to_string();
    println!("{text}\n");
    let title = format!("Question {}: {}\n", number as u8, number.title());
    assert!(text.starts_with(&title), "{text}");
    assert!(text.ends_with("\n  It has no answer yet."), "{text}");
    let is_plain = |c: char| c == '\n' || !c.is_control();
    assert!(text.chars().all(is_plain) && !text.contains("\n\n"));
    text
}

#[track_caller]
fn says(text: &str, all: &[&str]) {
    // Where a line ends doesn't matter.
    let text: Vec<_> = text.split_whitespace().collect();
    let text = text.join(" ");
    for part in all {
        assert!(text.contains(part), "{part:?} isn't in {text:?}");
    }
}

/// Each question says what was found, what a wrong answer costs, and what the
/// default is or that there is none.
#[test]
fn every_question_is_in_plain_words() {
    let rows = [
        own(),
        row(2, KeyState::LIVE, Some(Purpose::TREE)),
        row(3, KeyState::LOCKED, Some(Purpose::RPC_CA)),
        row(4, KeyState::DAMAGED, Some(Purpose::HTTPS_CA)),
        row(5, KeyState::DAMAGED, None),
        row(6, KeyState::LIVE, Some(Purpose::TOKEN)),
        row(7, KeyState::LOCKED, Some(Purpose::SESSION)),
    ];
    let former = other_node();
    let look = Look {
        former: Some(former),
        standing: Standing::NotKnown,
        bound: Some(RealmDomain::parse(REALM).unwrap()),
        root_file: Some([0xa7; 32]),
        recovery_key: Some([0x0b; 32]),
        ..look(&rows)
    };
    let (us, them) = (format!("This node: {}", node()), former.to_string());
    let (file, key) = ("a7".repeat(32), "0b".repeat(32));
    let id = ids().rpc_ca.to_string();
    let none = "There is no default";
    let wants: [(Number, &[&str]); 8] = [
        (
            Number::Session,
            &[
                &us,
                "there may have been one",
                "\"found\"",
                "for good",
                none,
            ],
        ),
        (
            Number::Name,
            &[
                &us,
                "never be changed",
                "takes no other: realm.test",
                "the same name again",
                "must be given up",
                none,
            ],
        ),
        (
            Number::Time,
            &[
                &us,
                "Nobody has vouched",
                "in UTC",
                "at most an hour apart",
                "a wrong date stays",
                "The default is to add 0 seconds",
                "\"go_back\" is normally no",
            ],
        ),
        (
            Number::Administrator,
            &[
                &us,
                "The realm: realm.test",
                "goes into the person's record",
                none,
            ],
        ),
        (
            Number::PolicyNumber,
            &[
                "The realm: realm.test",
                "\"documentation\"",
                "a test realm for good",
                none,
            ],
        ),
        (
            Number::Leftovers,
            &[
                &us,
                "Nobody can bring them back",
                "- Row 2: it can sign. The key that signs a realm's authorization tree: ",
                "- Row 3: it is locked, as a former identity's. The key of a realm's certificate \
                 authority for calls between nodes: ",
                "- Row 4: it is damaged, so what it says of itself may be wrong. The key of a \
                 realm's certificate authority for HTTPS: ",
                "- Row 5: it is damaged, so what it says of itself may be wrong. It doesn't say \
                 what it is for, or which key it is.",
                "- Row 6: it can sign. The key that signs a realm's tokens: ",
                "- Row 7: it is locked, as a former identity's. The key with which a realm's \
                 logins prove who they are: ",
                &id,
                "whose authorization tree was lost",
                "Only yes",
                none,
            ],
        ),
        (
            Number::RootFile,
            &[
                &format!("The encrypted root key: there, with the SHA3-256 {file}"),
                &format!("Its recovery key: there, with the SHA3-256 {key}"),
                "the only copy",
                "nobody can make another one",
                "Only yes",
                none,
            ],
        ),
        (
            Number::Before,
            &[
                &us,
                &them,
                "If no is wrong",
                "for good, unread",
                "49 MiB",
                "keys that are left over may be that realm's",
                none,
            ],
        ),
    ];
    assert_eq!(wants.each_ref().map(|(number, _)| *number), EVERY);
    for (number, want) in wants {
        says(&text(&look, number), want);
    }
}

/// The text follows what was found.
#[test]
fn a_question_says_what_was_found() {
    let rows = [own()];
    let new = look(&rows);
    says(
        &text(&new, Number::Session),
        &["it is certain that there was none", "\"found\""],
    );
    says(&text(&new, Number::Name), &["isn't bound to a name yet"]);
    let trusted = Look {
        trusted: true,
        standing: Standing::Realm(ids().realm),
        ..new.clone()
    };
    let realm = ids().realm.to_string();
    let session = text(&trusted, Number::Session);
    says(&session, &[&realm, "\"crl\"", "No second realm"]);
    assert!(!session.contains("found\""));
    says(
        &text(&trusted, Number::Time),
        &["vouched for the node's clock already", "closer together"],
    );
    let before = Look {
        standing: Standing::NotKnown,
        root_file: None,
        recovery_key: Some([1; 32]),
        ..new
    };
    says(&text(&before, Number::Before), &["No authority is known"]);
    let file = "The encrypted root key: not there";
    // What else is lost with the old one.
    let locked = ["locked with this root key", "crash copies", "access rules"];
    says(&text(&before, Number::RootFile), &[file, locked[0]]);
    says(&text(&before, Number::RootFile), &locked[1..]);
    // One whose facts nobody wrote.
    let odd = Question {
        number: Number::Name,
        facts: vec![1, 2, 3],
        said: None,
        why: Why::OtherFacts,
    };
    let want = ["can't be read. Don't answer it", "other facts"];
    says(&odd.to_string(), &want);
}

/// A person learns what is wrong with an answer, and why nothing is asked.
#[test]
fn what_is_wrong_is_in_plain_words() {
    let bad = RealmDomain::parse("").unwrap_err();
    let all = [
        Wrong::Session,
        Wrong::Domain(bad),
        Wrong::Again,
        Wrong::Bound,
        Wrong::Window,
        Wrong::Offset,
        Wrong::Administrator,
        Wrong::No,
        Wrong::Authority,
    ];
    let texts = all.map(|wrong| wrong.to_string());
    for (i, text) in texts.iter().enumerate() {
        println!("{text}");
        assert!(text.len() > 20 && !text.contains('\n'));
        assert!(texts.iter().skip(i + 1).all(|other| other != text));
        let why = Why::Wrong(all[i]).to_string();
        assert!(why.contains(text.as_str()) && why.contains("can't be taken"));
    }
    assert!(texts[1].ends_with(&bad.to_string()));
    let stop = Stop::NoRoom(vec![0, 1, 5]).to_string();
    says(&stop, &["these rows: 0, 1, 5.", "nothing was changed"]);
    says(&Stop::Table.to_string(), &["nothing was changed"]);
}

// ---- Which answers count -------------------------------------------------

/// One changed fact, and the questions whose answers no longer count.
#[test]
fn an_answer_counts_only_for_its_own_facts() {
    let tree = row(2, KeyState::LIVE, Some(Purpose::TREE));
    let rows = [own(), tree];
    let full = Look {
        former: Some(other_node()),
        standing: Standing::NotKnown,
        root_file: Some([7; 32]),
        ..look(&rows)
    };
    let person = Person::new();
    let locked = [
        own(),
        Row {
            state: KeyState::LOCKED,
            ..tree
        },
    ];
    let moved = [own(), Row { row: 3, ..tree }];
    let unnamed = [own(), Row { key: None, ..tree }];
    let more = [own(), tree, row(4, KeyState::DAMAGED, None)];
    let with_rows = |rows| Look {
        rows,
        ..full.clone()
    };
    let bound = |name| Look {
        bound: Some(RealmDomain::parse(name).unwrap()),
        ..full.clone()
    };
    let mut file = full.clone();
    file.root_file = Some([8; 32]);
    let mut key = full.clone();
    key.recovery_key = Some([7; 32]);
    let mut former = full.clone();
    former.former = None;
    let mut trusted = full.clone();
    trusted.trusted = true;
    let mut standing = full.clone();
    standing.standing = Standing::NoRealm;
    let mut another = full.clone();
    another.node = other_node();
    another.former = None;
    use Number::*;
    let cases: [(&str, Look<'_>, &[Number]); 11] = [
        (
            "another node",
            another,
            &[Session, Name, Time, Leftovers, Before],
        ),
        ("a certain answer", standing, &[Session]),
        ("a trusted clock", trusted, &[Time]),
        ("a bound name", bound(REALM), &[Name]),
        ("another file", file, &[RootFile]),
        ("a recovery key beside it", key, &[RootFile]),
        ("no former authority", former, &[Before]),
        ("a locked key", with_rows(&locked), &[Leftovers]),
        ("another row", with_rows(&moved), &[Leftovers]),
        ("a key without a name", with_rows(&unnamed), &[Leftovers]),
        ("one more", with_rows(&more), &[Leftovers]),
    ];
    answered(&full, &person, |answers, _| {
        ready(&full, answers);
        for (what, look, expected) in &cases {
            let questions = open(look, Some(answers));
            assert_eq!(numbers(&questions), *expected, "{what}");
            for question in questions {
                assert_eq!(question.why, Why::OtherFacts, "{what}");
            }
        }
    });
}

/// The two questions that wait for the name are about it.
#[test]
fn another_name_needs_its_own_answers() {
    let rows = [own()];
    let look = look(&rows);
    answered(&look, &Person::new(), |answers, _| {
        let mut answers = answers.clone();
        let name = answers.name.as_mut().unwrap();
        name.domain = Str::Borrowed("other.test");
        name.again = Str::Borrowed("other.test");
        let questions = open(&look, Some(&answers));
        let expected = [Number::Administrator, Number::PolicyNumber];
        assert_eq!(numbers(&questions), expected);
        assert!(questions.iter().all(|q| q.why == Why::OtherFacts));
    });
}

/// Every single changed octet of the repeated facts.
#[test]
fn facts_are_compared_as_octets() {
    let rows = [own()];
    let look = look(&rows);
    answered(&look, &Person::new(), |answers, _| {
        let facts = answers.session.as_ref().unwrap().facts.to_vec();
        for at in 0..=facts.len() {
            let mut changed = facts.clone();
            match changed.get_mut(at) {
                Some(octet) => *octet ^= 1,
                None => changed.push(0),
            }
            let mut answers = answers.clone();
            answers.session.as_mut().unwrap().facts = Bytes::Borrowed(&changed);
            let questions = open(&look, Some(&answers));
            assert_eq!(numbers(&questions), [Number::Session]);
            assert_eq!(questions[0].why, Why::OtherFacts);
        }
    });
}

#[test]
fn a_name_is_given_twice_and_is_a_realms() {
    let rows = [own()];
    let look = look(&rows);
    let named = |domain: &str, again: &str| Person {
        domain: domain.into(),
        again: again.into(),
        ..Person::new()
    };
    for (domain, again) in [(REALM, "realm.tset"), (REALM, "Realm.test"), (REALM, "")] {
        let why = why(&look, &named(domain, again), Number::Name);
        assert_eq!(why, Why::Wrong(Wrong::Again));
    }
    for bad in [
        "",
        "Realm.test",
        "realm..test",
        "-a.test",
        "a b.test",
        "a\n.test",
    ] {
        let why = why(&look, &named(bad, bad), Number::Name);
        assert!(matches!(why, Why::Wrong(Wrong::Domain(_))), "{bad:?}");
    }
    let longest = common::longest_name();
    let found = founding(&look, &named(&longest, &longest));
    assert_eq!(found.domain.as_str(), longest);
    // A node keeps the name that it is bound to.
    let bound = Look {
        bound: Some(RealmDomain::parse("other.test").unwrap()),
        ..look.clone()
    };
    let why = why(&bound, &Person::new(), Number::Name);
    assert_eq!(why, Why::Wrong(Wrong::Bound));
    let look = Look {
        bound: Some(RealmDomain::parse(REALM).unwrap()),
        ..look
    };
    assert_eq!(founding(&look, &Person::new()).domain.as_str(), REALM);
}

#[test]
fn the_other_answers_have_their_bounds() {
    let rows = [own(), row(3, KeyState::DAMAGED, None)];
    let look = Look {
        standing: Standing::NotKnown,
        root_file: Some([1; 32]),
        ..look(&rows)
    };
    // The administrator's name is what they type to log in.
    let longest = "a".repeat(63);
    let over = "a".repeat(64);
    for name in [
        "",
        "two\nlines",
        "\u{1b}[2J",
        "Test Administrator",
        "Alice",
        "-alice",
        "alice-",
        "al.ice",
        "al_ice",
        "ren\u{e9}e",
        "878fbe57-ed34-8ffd-bad7-b61fbb89c97e",
        &over,
    ] {
        let person = Person {
            name: name.into(),
            ..Person::new()
        };
        let wrong = Why::Wrong(Wrong::Administrator);
        assert_eq!(
            why(&look, &person, Number::Administrator),
            wrong,
            "{name:?}"
        );
    }
    for name in ["a", "7", "alice-2", &longest] {
        let person = Person {
            name: name.into(),
            ..Person::new()
        };
        let rows = [own()];
        let look = self::look(&rows);
        assert_eq!(founding(&look, &person).administrator, name);
    }
    let no = Person {
        yes: false,
        ..Person::new()
    };
    for number in [Number::Leftovers, Number::RootFile] {
        assert_eq!(why(&look, &no, number), Why::Wrong(Wrong::No));
    }
    // A yes without an authority, a no with one, and the node's own.
    for (was, authority) in [
        (true, None),
        (false, Some(other_node())),
        (true, Some(node())),
    ] {
        let person = Person {
            was,
            authority,
            ..Person::new()
        };
        let wrong = Why::Wrong(Wrong::Authority);
        assert_eq!(why(&look, &person, Number::Before), wrong);
    }
}

// ---- The time ------------------------------------------------------------

fn time(trusted: bool, person: &Person) -> Result<Time, Why> {
    let rows = [own()];
    let look = Look {
        trusted,
        ..look(&rows)
    };
    answered(&look, person, |answers, _| {
        match ask(&look, Some(answers)).unwrap() {
            Outcome::Ready(Plan::Found(founding)) => match founding.time {
                Vouched::Person(time) => Ok(time),
                Vouched::Servers => panic!("nobody waited for servers"),
            },
            Outcome::Open(questions) => {
                assert_eq!(numbers(&questions), [Number::Time]);
                Err(questions[0].why)
            }
            Outcome::Ready(plan) => panic!("{plan:?}"),
        }
    })
}

fn window(earliest: i64, latest: i64, offset: i64) -> Person {
    Person {
        earliest,
        latest,
        offset,
        ..Person::new()
    }
}

/// Public time servers that vouch for the clock spare a person question 3,
/// and an answer to it isn't used.
#[test]
fn servers_that_vouch_answer_the_time() {
    let rows = [own()];
    let new = look(&rows);
    let vouched = Look {
        said: Said::Vouches,
        trusted: true,
        ..new.clone()
    };
    assert_eq!(
        numbers(&open(&vouched, None)),
        [Number::Session, Number::Name]
    );
    answered(&vouched, &Person::new(), |answers, asked| {
        assert!(!asked.contains(&Number::Time));
        let mut answers = answers.clone();
        // One that would be refused changes nothing.
        answers.time = Some(types::TimeAnswer {
            facts: Bytes::Borrowed(&[]),
            earliest: types::Date {
                seconds: 1,
                nanos: 0,
            },
            latest: types::Date {
                seconds: 0,
                nanos: 0,
            },
            offset_s: 7,
            go_back: true,
        });
        let Plan::Found(founding) = ready(&vouched, &answers) else {
            panic!("a founding");
        };
        assert_eq!(founding.time, Vouched::Servers);
    });
}

/// What public time servers have said stands beside question 3 alone, and
/// isn't one of its facts.
#[test]
fn what_servers_say_is_no_fact() {
    let rows = [own()];
    let plain = look(&rows);
    let asked = open(&plain, None);
    let time = |questions: &[Question]| {
        let time = questions.iter().find(|q| q.number == Number::Time);
        time.unwrap().clone()
    };
    assert_eq!(time(&asked).said, None);
    says(&time(&asked).to_string(), &["What time is it?"]);
    assert!(!time(&asked).to_string().contains("servers"));
    let all = [
        Network::Absent,
        Network::Off,
        Network::Trying,
        Network::NoAddress,
        Network::NoNameServer,
        Network::NoAnswer,
        Network::Disagree,
        Network::Agreed,
        Network::Refused,
    ];
    let mut texts = Vec::new();
    for network in all {
        let look = Look {
            said: Said::Only(network),
            ..plain.clone()
        };
        let asked_now = open(&look, None);
        for (now, before) in asked_now.iter().zip(&asked) {
            assert_eq!(now.facts, before.facts);
            assert_eq!(now.said.is_some(), now.number == Number::Time);
        }
        let text = time(&asked_now).to_string();
        println!("{text}\n");
        says(&text, &["Public time servers: ", "isn't one of the facts"]);
        assert!(!texts.contains(&text));
        texts.push(text);
    }
    // An answer that was given beside one of them counts beside another.
    answered(&plain, &Person::new(), |answers, _| {
        for network in all {
            let look = Look {
                said: Said::Only(network),
                ..plain.clone()
            };
            ready(&look, answers);
        }
    });
}

#[test]
fn a_window_is_an_hour_at_most() {
    let bad = Err(Why::Wrong(Wrong::Window));
    for trusted in [false, true] {
        assert!(time(trusted, &window(NOW, NOW + 3_600, 0)).is_ok());
        assert!(time(trusted, &window(NOW, NOW, 0)).is_ok());
        for (earliest, latest) in [
            (NOW, NOW + 3_601),
            (NOW + 1, NOW),
            (i64::MIN, i64::MAX),
            (i64::MAX, i64::MAX),
        ] {
            assert_eq!(time(trusted, &window(earliest, latest, 0)), bad);
        }
    }
}

#[test]
fn the_time_is_the_clocks_plus_the_offset_within_the_window() {
    let at = |offset, clock| {
        let time = time(false, &window(NOW, NOW + 600, offset)).unwrap();
        time.moment(date(clock))
    };
    assert_eq!(at(0, NOW), Ok(date(NOW)));
    assert_eq!(at(0, NOW + 600), Ok(date(NOW + 600)));
    assert_eq!(at(0, NOW - 1), Err(Outside(Some(date(NOW - 1)))));
    assert_eq!(at(0, NOW + 601), Err(Outside(Some(date(NOW + 601)))));
    // A clock that is an hour behind, and one that is a day ahead.
    assert_eq!(at(3_600, NOW - 3_590), Ok(date(NOW + 10)));
    assert_eq!(at(-86_400, NOW + 86_410), Ok(date(NOW + 10)));
    // A nanosecond past the end.
    let late = Date::new(NOW + 600, 1).unwrap();
    let time = time(false, &window(NOW, NOW + 600, 0)).unwrap();
    assert_eq!(time.moment(late), Err(Outside(Some(late))));
    // No date at all.
    assert_eq!(at(i64::MAX, NOW), Err(Outside(None)));
    assert_eq!(at(i64::MIN, NOW), Err(Outside(None)));
}

#[test]
fn on_a_trusted_clock_the_window_is_shorter_than_the_offset() {
    let bad = Err(Why::Wrong(Wrong::Offset));
    for offset in [60, -60] {
        assert!(time(true, &window(NOW, NOW + 59, offset)).is_ok());
        for length in [60, 61, 3_600] {
            assert_eq!(time(true, &window(NOW, NOW + length, offset)), bad);
            assert!(time(false, &window(NOW, NOW + length, offset)).is_ok());
        }
    }
    assert!(time(true, &window(NOW, NOW + 3_600, 0)).is_ok());
    assert!(time(true, &window(NOW, NOW, i64::MIN)).is_ok());
}

/// A clock is `wrong` seconds off, and is corrected once. From then on, for
/// two days, does the same answer correct it again?
fn is_added_twice(trusted: bool, length: i64, wrong: i64) -> bool {
    let answer = window(NOW, NOW + length, -wrong);
    let first = time(trusted, &answer).unwrap();
    // What the clock says, when the true time is NOW + 5.
    let corrected = first.moment(date(NOW + 5 + wrong)).unwrap();
    assert_eq!(corrected, date(NOW + 5));
    if !trusted {
        // The clock is trusted now, so these facts are no longer true.
        let rows = [own()];
        let before = look(&rows);
        let after = Look {
            trusted: true,
            ..before.clone()
        };
        return answered(&before, &answer, |answers, _| {
            numbers(&open(&after, Some(answers))) != [Number::Time]
        });
    }
    (NOW + 5..NOW + 172_800).any(|clock| first.moment(date(clock)).is_ok())
}

#[test]
fn no_offset_is_added_twice() {
    for wrong in [-3_600, 3_600, -86_400] {
        assert!(!is_added_twice(false, 600, wrong), "{wrong}");
    }
    // A trusted clock that was behind.
    for wrong in [-7, -60, -3_600, -86_400] {
        assert!(!is_added_twice(true, 6, wrong), "{wrong}");
    }
}

/// The one gap: a trusted clock that was ahead says the old time again once
/// that much time has passed. So such an answer is for one use.
#[test]
fn an_answer_that_sets_a_trusted_clock_back_is_for_one_use() {
    assert!(is_added_twice(true, 6, 3_600));
    for (trusted, offset, once) in [
        (true, -3_600, true),
        (true, 3_600, false),
        (true, 0, false),
        (false, -3_600, false),
    ] {
        let time = time(trusted, &window(NOW, NOW + 6, offset)).unwrap();
        assert_eq!(time.is_for_one_use(), once, "{trusted}, {offset}");
        assert_eq!(time.offset(), offset);
        assert!(!time.may_go_back());
    }
    let rows = [own()];
    let look = Look {
        trusted: true,
        ..look(&rows)
    };
    answered(&look, &window(NOW, NOW + 6, -3_600), |answers, _| {
        let left = without_time(answers);
        let body = Body::of_answers(&left).unwrap();
        let questions = open(&look, body.as_answers().as_ref());
        assert_eq!(numbers(&questions), [Number::Time]);
        assert_eq!(questions[0].why, Why::Missing);
    });
}

// ---- Leftovers -----------------------------------------------------------

#[test]
fn what_becomes_of_each_row() {
    let purposes = [
        None,
        Some(Purpose::OPERATIONAL),
        Some(Purpose::RPC_CA),
        Some(Purpose::HTTPS_CA),
        Some(Purpose::TREE),
        Some(Purpose::TOKEN),
        Some(Purpose::SESSION),
        // No version has it yet.
        Some(Purpose(7)),
    ];
    let fates = |state| purposes.map(|purpose| row(1, state, purpose).fate());
    use Fate::*;
    assert_eq!(fates(KeyState::DAMAGED), [Leftover; 8]);
    assert_eq!(fates(KeyState::DESTROYED), [Going; 8]);
    assert_eq!(fates(KeyState::UNKNOWN), [Stays; 8]);
    let live = [
        Stays, Stays, Leftover, Leftover, Leftover, Leftover, Leftover, Stays,
    ];
    assert_eq!(fates(KeyState::LIVE), live);
    assert_eq!(fates(KeyState::LOCKED), live);
    assert_eq!(fates(KeyState::FORMER), [Stays; 8]);
}

#[test]
fn every_kind_of_leftover_is_asked_about_in_the_order_of_the_rows() {
    let rows = [
        row(7, KeyState::DAMAGED, None),
        row(5, KeyState::LOCKED, Some(Purpose::HTTPS_CA)),
        row(6, KeyState::DAMAGED, Some(Purpose::OPERATIONAL)),
        row(4, KeyState::DESTROYED, Some(Purpose::TREE)),
        row(3, KeyState::LIVE, Some(Purpose::TREE)),
        row(2, KeyState::LIVE, Some(Purpose::RPC_CA)),
        row(1, KeyState::FORMER, Some(Purpose::OPERATIONAL)),
        own(),
    ];
    let look = look(&rows);
    let found = founding(&look, &Person::new());
    let left: Vec<_> = found.leftovers.iter().map(|r| r.row).collect();
    assert_eq!(left, [2, 3, 5, 6, 7]);
    // The order in which the key service lists them doesn't matter.
    let mut turned = rows;
    turned.reverse();
    let turned = Look {
        rows: &turned,
        ..look.clone()
    };
    assert_eq!(open(&look, None), open(&turned, None));
}

#[test]
fn rows_that_stay_must_leave_room() {
    let stay = |n: u8| (1..=n).map(|n| row(n, KeyState::UNKNOWN, None));
    // The node's own key, 4 that stay, and 3 new ones.
    let rows: Vec<_> = [own()].into_iter().chain(stay(4)).collect();
    founding(&look(&rows), &Person::new());
    let rows: Vec<_> = [own()].into_iter().chain(stay(5)).collect();
    let stop = Err(Stop::NoRoom(vec![0, 1, 2, 3, 4, 5]));
    assert_eq!(ask(&look(&rows), None), stop);
    // Six, whatever the node's own key.
    let rows: Vec<_> = stay(6).collect();
    let stop = Err(Stop::NoRoom(vec![1, 2, 3, 4, 5, 6]));
    assert_eq!(ask(&look(&rows), None), stop);
    // A node without its operational key needs a row for it as well.
    let rows: Vec<_> = stay(4).collect();
    founding(&look(&rows), &Person::new());
    let rows: Vec<_> = stay(5).collect();
    let stop = Err(Stop::NoRoom(vec![1, 2, 3, 4, 5]));
    assert_eq!(ask(&look(&rows), None), stop);
}

#[test]
fn a_table_that_cant_be_is_refused() {
    for rows in [
        vec![own(), own()],
        vec![row(8, KeyState::LIVE, Some(Purpose::TREE))],
        (0..9)
            .map(|n| row(n % 8, KeyState::DAMAGED, None))
            .collect(),
    ] {
        assert_eq!(ask(&look(&rows), None), Err(Stop::Table));
    }
    // A full one of leftovers is no such table.
    let rows: Vec<_> = (0..8).map(|n| row(n, KeyState::DAMAGED, None)).collect();
    assert_eq!(founding(&look(&rows), &Person::new()).leftovers.len(), 8);
}

// ---- The object IDs ------------------------------------------------------

#[test]
fn the_ids_are_the_nodes_and_of_their_classes() {
    let ids = ids();
    assert_eq!(ids.root(), ids.realm);
    let made: [(ObjectId, Class); IDS] = [
        (ids.realm, Class::REALM),
        (ids.rpc_ca, Class::GENERAL),
        (ids.https_ca, Class::GENERAL),
        (ids.administrator, Class::PRINCIPAL),
        (ids.administrators, Class::GROUP),
        (ids.service, Class::PRINCIPAL),
        (ids.registry, Class::PRINCIPAL),
    ];
    for (i, (id, class)) in made.iter().enumerate() {
        assert_eq!((id.authority(), id.class()), (node(), *class));
        assert!(made.iter().skip(i + 1).all(|(other, _)| other != id));
    }
    assert_eq!(
        (ids.node.authority(), ids.node.class()),
        (node(), Class::NODE)
    );
    // A later session finds three of them by the realm's ID alone.
    for (place, id) in [
        (Place::Administrator, ids.administrator),
        (Place::Administrators, ids.administrators),
        (Place::Service, ids.service),
    ] {
        let at = Ids::at(&ids.realm, place).unwrap();
        assert_eq!(at[..], id.octets()[..24], "{place:?}");
    }
    // The numbers end, and no founding made this ID.
    let last = ObjectId::from_parts(node(), u64::MAX - 4, 1, Class::REALM, ids.realm.random());
    assert!(Ids::at(&last, Place::Administrators).is_some());
    assert_eq!(Ids::at(&last, Place::Service), None);
}

/// The next number of a revocation list, or a generation: each of the four
/// can be the highest.
#[test]
fn numbers_rise_whatever_was_lost() {
    use aspis_ceremony::numbers::next;
    let at = |seconds| Some(UnixTime::new(seconds).unwrap());
    // 2026-01-01, and 2027-01-01.
    const FIRST: i64 = 1_767_225_600;
    const LATER: i64 = 1_798_761_600;
    assert_eq!(next(&[], 0, None, None), 1);
    assert_eq!(next(&[7, 9, 8], 3, None, None), 10);
    assert_eq!(next(&[7], 12, None, None), 13);
    assert_eq!(next(&[7], 12, None, Some(40)), 40);
    assert_eq!(next(&[7], 12, None, Some(2)), 13);
    // 2027-01-01 is this many minutes after 1970, whatever the seconds.
    for seconds in [0, 59] {
        assert_eq!(next(&[7], 12, at(LATER + seconds), Some(40)), 29_979_360);
    }
    assert_eq!(next(&[7], 12, at(LATER + 60), None), 29_979_361);
    // A second session in the same minute.
    assert_eq!(next(&[29_979_360], 12, at(LATER), None), 29_979_361);
    assert_eq!(next(&[7], 29_979_360, at(LATER), None), 29_979_361);
    assert_eq!(next(&[7], 12, at(LATER), Some(30_000_000)), 30_000_000);
    // A date before 2026 is no date.
    assert_eq!(next(&[7], 12, at(FIRST - 1), None), 13);
    assert_eq!(next(&[7], 12, at(FIRST), None), 29_453_760);
    assert_eq!(next(&[u64::MAX], 0, None, None), u64::MAX);
}

#[test]
fn ids_need_numbers_a_node_and_randomness() {
    let block = |size| Counter::new().reserve(size).unwrap().recorded();
    let random = [[1; 5]; IDS];
    assert!(Ids::make(node(), &mut block(7), &random).is_some());
    assert!(Ids::make(node(), &mut block(6), &random).is_none());
    assert!(Ids::make(Uuid::from_octets([1; 16]), &mut block(7), &random).is_none());
    for zeros in 0..IDS {
        let mut random = random;
        random[zeros] = [0; 5];
        assert!(Ids::make(node(), &mut block(7), &random).is_none());
    }
}
