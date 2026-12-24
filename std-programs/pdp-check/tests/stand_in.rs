// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm of `programs/test-tree`, which the boot tests `pdp-serves` and
//! `pdp-restore` ask about: Cedar takes its schema and its policies, a real
//! replica reads it, and each question gets the answer that
//! `aspis_test_tree::who` says. The clients in `programs/test-entry` write the
//! same requests with the same library.

use std::time::Duration;

use aspis_authzen::{
    Asked, Channel, Context, Decision, MAX_TEXT, Principal, Resource, Semantic, Token,
};
use aspis_object_id::ObjectId;
use aspis_pdp::{At, Look, Rules, serve::Trees};
use aspis_policy::{
    grants::Moment,
    parents::Table,
    roles::{Managed, Role},
};
use aspis_policy_load::{
    Schemas,
    tree::{BOUNDS, Statics},
};
use aspis_test_tree::{
    papers::EARLIEST,
    site::Site,
    who::{
        ANN, BOB, BOOK, BOX, CASE, ENDED, EVE, GIVEN, ITEM, ITEM_TYPE, LOOK, MANY, READ, SHAKE,
        SHELF, WHOLE, may_look, one_of_many,
    },
};
use aspis_tree_replica::{
    Next, Replica, Roots, Time,
    source::{Both, Clock},
};
use aspis_x509::EnterpriseNumber;

struct Date;

impl Clock for Date {
    fn date(&mut self) -> Option<i64> {
        Some(EARLIEST)
    }
}

/// A clock that stands still: nothing here is about time.
struct Still;

impl Look for Still {
    fn now(&self) -> Duration {
        Duration::ZERO
    }

    fn deadline(&self) -> Option<Duration> {
        None
    }
}

struct Thing(&'static str, ObjectId);

impl Resource for Thing {
    fn kind(&self) -> &str {
        self.0
    }

    fn id(&self) -> ObjectId {
        self.1
    }
}

const CONTEXT: Context<'static> = Context {
    token: Some(Token {
        iss: "https://example.org",
        scopes: &[READ],
        exp: 4_000_000_000,
        acr: None,
        auth_time: None,
    }),
    channel: Channel::Local,
    min_epoch: None,
};

const ROLE: Role<'static> = Role {
    number: aspis_test_tree::who::MAY_SEARCH,
    types: &[Managed {
        name: ITEM,
        id: Some(ITEM_TYPE),
    }],
    may_search: true,
};

/// The node's copy of the tree, up to this epoch.
fn replica(epoch: u64) -> (Replica<Both<Site, Date>>, Time) {
    let mut site = Site::new(EARLIEST, 1).unwrap();
    assert!(site.serve(epoch));
    let world = Both {
        source: site,
        clock: Date,
    };
    let roots = Roots::on_this_node(world, Some(EnterpriseNumber::example()), 1);
    let mut replica = Replica::new(roots, BOUNDS, 1);
    let mut now = Time(1);
    while replica.decide_on(now).is_err() {
        assert!(now < Time(60_000_000_000), "{:?}", replica.problem());
        now = match replica.step(now) {
            Next::Now => now.after(1_000_000),
            Next::At(at) => at.max(now.after(1_000_000)),
        };
    }
    (replica, now)
}

/// Asks one question of a tree, with the rules that it has.
fn with<T>(epoch: u64, ask: impl FnOnce(&mut Rules, &At<'_>) -> T) -> T {
    let (replica, now) = replica(epoch);
    let tree = Trees::newest(&replica, now).unwrap();
    assert_eq!(tree.epoch.get(), epoch);
    let schemas = Schemas::whole(tree.records).unwrap();
    let statics = Statics::whole(tree.records).unwrap();
    let at = At {
        records: tree.records,
        epoch: tree.epoch,
        parents: &Table::new(),
        date: Some(Moment {
            seconds: EARLIEST,
            nanos: 0,
        }),
        role: &ROLE,
        look: &Still,
    };
    ask(&mut Rules::new(schemas, statics), &at)
}

fn permits(rules: &mut Rules, at: &At<'_>, who: ObjectId, action: &str, what: &Thing) -> bool {
    let mut buf = vec![0; MAX_TEXT];
    let request = aspis_authzen::evaluate(&mut buf, Principal(who), &CONTEXT, action, what);
    let answer = rules.evaluate(at, request.unwrap()).unwrap();
    let asked: Asked = CONTEXT.asked();
    matches!(
        aspis_authzen::decision(&answer, &asked).unwrap(),
        Decision::Permit(_)
    )
}

#[test]
fn everybody_gets_what_the_table_says() {
    let people = [ANN, BOB, EVE, one_of_many(0), one_of_many(MANY - 1)];
    for epoch in WHOLE..=ENDED {
        let permitted = with(epoch, |rules, at| {
            let mut permitted = 0;
            for who in people {
                for what in [BOOK, BOX, SHELF] {
                    let thing = Thing(ITEM, what);
                    let got = permits(rules, at, who, LOOK, &thing);
                    assert_eq!(got, may_look(&who, &what, epoch), "{who} {what} {epoch}");
                    permitted += usize::from(got);
                    assert!(!permits(rules, at, who, SHAKE, &thing));
                    // Her role isn't for this type.
                    assert!(!permits(rules, at, who, LOOK, &Thing(CASE, what)));
                }
            }
            permitted
        });
        // Both of the crowd, Bob, and one more while somebody has the book.
        assert_eq!(
            permitted,
            if epoch == WHOLE || epoch == GIVEN {
                4
            } else {
                3
            }
        );
    }
}

/// The longest batch, whose request and answer are longer than a message of the
/// kernel's.
#[test]
fn a_batch_of_64() {
    let things = [BOOK, BOX, SHELF].map(|id| Thing(ITEM, id));
    let questions: Vec<_> = (0..64)
        .map(|n| (LOOK, &things[n % 3] as &dyn Resource))
        .collect();
    let mut buf = vec![0; MAX_TEXT];
    let semantic = Semantic::ExecuteAll;
    let request =
        aspis_authzen::evaluations(&mut buf, Principal(BOB), &CONTEXT, semantic, &questions);
    let request = request.unwrap();
    let answer = with(GIVEN, |rules, at| rules.evaluations(at, request).unwrap());
    assert!(request.len() > 8_192 && answer.len() > 8_192);
    let all = aspis_authzen::decisions(&answer, &CONTEXT.asked(), 64, semantic).unwrap();
    let all: Vec<bool> = all.map(|d| matches!(d, Decision::Permit(_))).collect();
    assert_eq!(all, (0..64).map(|n| n % 3 != 2).collect::<Vec<_>>());
}

#[test]
fn the_searches() {
    with(WHOLE, |rules, at| {
        let shelf = Thing(ITEM, SHELF);
        let (mut all, mut token): (Vec<ObjectId>, Option<String>) = (Vec::new(), None);
        let mut pages = 0;
        loop {
            let mut buf = vec![0; MAX_TEXT];
            let page = token.as_deref();
            let request =
                aspis_authzen::search_subject(&mut buf, &CONTEXT, LOOK, &shelf, page).unwrap();
            let answer = rules.search_subject(at, request).unwrap();
            let page = aspis_authzen::subjects(&answer).unwrap();
            all.extend(page.results.map(|Principal(id)| id));
            token = page.next.map(|t| t.chars().collect());
            pages += 1;
            if token.is_none() {
                break;
            }
        }
        let mut want: Vec<_> = (0..MANY).map(one_of_many).collect();
        all.sort();
        want.sort();
        assert_eq!((all, pages), (want, 2));

        let mut buf = vec![0; MAX_TEXT];
        let book = Thing(ITEM, BOOK);
        let request =
            aspis_authzen::search_action(&mut buf, Principal(ANN), &CONTEXT, &book, None).unwrap();
        let answer = rules.search_action(at, request).unwrap();
        let page = aspis_authzen::actions(&answer).unwrap();
        let all: Vec<String> = page.results.map(|a| a.chars().collect()).collect();
        assert_eq!(all, [LOOK]);
    });
}
