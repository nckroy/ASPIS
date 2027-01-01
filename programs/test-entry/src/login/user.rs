// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program that logs the realm's first administrator in, and binds things for
//! them with the tokens that it gets (C38; ADR 0099). It stands in the
//! place of the window manager, whose login pad comes later.
//!
//! The variable `part` says what it does:
//!
//! - none, [`whole`]: from the first code to the suspension.
//! - `waits` and then `again`, the two boots of one disk: wrong tries, and what
//!   is left of them after a hard stop.
//! - `killed`: the provider ends at four points (`programs/provider/src/dies.rs`),
//!   and then the policy decision point.
//! - `undated`: a node without a date, which the administrator confirms, and
//!   which goes on and back.
//! - `short` and then `restored`: the disk in another machine.
//! - `held`: a login that stays open while the runner looks at the memory.
//!
//! **Times in the log are for people to read.** No test holds anybody to them.

use super::alloc::{rc::Rc, string::String, vec::Vec};
use core::cell::RefCell;

use aspis_interfaces::aspis::login::v1::types::Ending;
use aspis_session::shown::NotShown;
use aspis_test_tree::MARKER;
use idl_rt::rpc::v1::types::TokenProblem;

use super::{
    NAME,
    pad::{No, Opened, Pad},
    people::People,
    secret::{CODE, PASSPHRASE, TOO_SHORT, WRONG},
    tokens::{Key, Thief, Tokens},
};
use crate::{
    Process,
    authz::realm::today,
    chain::{Cast, Founder, GIVE, SUSPEND},
    pdp::{
        By, WAIT_MS,
        names::{Names, is_revoked},
        now,
        p_buys::{Open, READ, wanted},
        shows::{self, Dated, Shows, since},
    },
    sleep_ms, stay,
    timed::Reader,
};

/// What the tokens are good for: the test's thing, and the realm's people.
const SCOPES: &str = "aspis.catalog/1/discover org.example.shelf/1/* aspis.people/1/*";
/// So many wrong tries cost nothing (`aspis_provider::numbers::NAME`), and the
/// first waits after that, in seconds.
const FREE: u32 = 5;
const WAITS_S: [u32; 3] = [5, 10, 20];
/// A token is over after that, in seconds: it holds for ten minutes, and
/// managers allow for a minute more or less.
const LONGER_THAN_A_TOKEN: i64 = 15 * 60;

/// The program, with all that it keeps.
struct User<'p> {
    cast: Cast,
    founder: Founder<'p>,
    names: Names<'p>,
    buyer: Shows<'p>,
    pad: Pad<'p>,
    key: Rc<RefCell<Key<'p>>>,
    public: Vec<u8>,
}

impl<'p> User<'p> {
    fn new(p: &mut Process<'p, '_>, cast: Cast, founder: Founder<'p>) -> Self {
        let key = Key::new(p);
        let public = key.borrow().public();
        Self {
            cast,
            founder,
            names: Names::new(p, cast),
            buyer: Shows::new(p, "shop", cast.program, &[]),
            pad: Pad::new(p),
            key,
            public,
        }
    }

    /// The first login, with the code.
    fn first(&mut self, p: &Process<'p, '_>) -> Opened {
        let began = now();
        let opened = self.pad.first_passphrase(NAME, &CODE, &PASSPHRASE);
        let opened = self.is_ann(opened);
        assert!(opened.new_code && opened.wrong_tries == 0, "{opened:?}");
        let ms = since(began);
        say!(
            p,
            "the code and a new passphrase opened a login after {ms} ms"
        );
        opened
    }

    /// The same with the passphrase.
    fn logs_in(&mut self, p: &Process<'p, '_>, wrong_tries: u32) -> Opened {
        let began = now();
        let opened = self.pad.log_in(NAME, &PASSPHRASE);
        let opened = self.is_ann(opened);
        assert_eq!(opened.wrong_tries, wrong_tries, "wrong tries before it");
        assert!(!opened.new_code);
        let ms = since(began);
        say!(
            p,
            "the passphrase opened a login after {ms} ms, with {wrong_tries} wrong tries before"
        );
        opened
    }

    fn is_ann(&self, opened: Result<Opened, No>) -> Opened {
        match opened {
            Ok(opened) => {
                assert_eq!(opened.person, self.cast.ann.octets());
                assert_eq!(opened.name, NAME);
                // She is an administrator, and is asked for a date if there
                // is none.
                assert_eq!(opened.asked, opened.no_date);
                opened
            }
            Err(no) => panic!("no login: {no:?}"),
        }
    }

    fn access(&mut self, login: u64) -> Result<String, No> {
        self.pad.renew(login, &self.public, SCOPES)
    }

    /// Both tokens of a login.
    fn tokens(&mut self, p: &Process<'p, '_>, login: u64) -> Tokens<'p> {
        let began = now();
        let access = self.access(login);
        let program = self.pad.renew_program(login, &self.public);
        let ms = since(began);
        match (access, program) {
            (Ok(access), Ok(program)) => {
                let (a, w) = (access.len(), program.len());
                say!(p, "two tokens of {a} and {w} octets came after {ms} ms");
                Tokens::new(access, program, self.key.clone())
            }
            (access, program) => panic!("no tokens: {:?} {:?}", access.err(), program.err()),
        }
    }

    /// One try to bind the thing.
    fn once(&mut self, by: &mut impl Dated) -> Result<shows::Opened<'p>, NotShown> {
        self.buyer.once(&wanted(self.cast.thing, &READ), by)
    }

    /// Binds the thing, and uses it.
    fn binds(&mut self, p: &Process<'p, '_>, by: &mut Tokens<'p>, which: &str) -> (Open<'p>, u64) {
        match self.buyer.binds(&wanted(self.cast.thing, &READ), by) {
            Ok(opened) => {
                let mut session = Open::on(opened.session);
                assert!(session.looks().is_ok(), "the session is no good");
                say!(p, "the {which} bind took {} ms", opened.ms);
                (session, opened.lasts.number)
            }
            Err(e) => panic!("the {which} bind: {e}"),
        }
    }

    /// What is wrong with these tokens, by the manager.
    fn is_rejected(&mut self, by: &mut impl Dated) -> TokenProblem {
        match self.once(by) {
            Err(NotShown::Call {
                error: "token_rejected",
                problem: Some(problem),
                ..
            }) => problem,
            Err(e) => panic!("another refusal: {e:?}"),
            Ok(_) => panic!("the tokens are good for a session"),
        }
    }

    /// Waits until these tokens are over for the manager. It asks for the date
    /// every few seconds, and takes a proof of another date for a bad one.
    fn is_over(&mut self, by: &mut impl Dated) {
        let end = By::ms(WAIT_MS);
        loop {
            match self.is_rejected(by) {
                TokenProblem::EXPIRED => return,
                TokenProblem::BAD_PROOF if !end.is_over() => sleep_ms(1_000),
                other => panic!("another problem: {}", other.0),
            }
        }
    }

    /// Ann gets her right on the thing.
    fn gives(&mut self, p: &Process<'p, '_>) {
        let epoch = self.founder.change(GIVE);
        self.names.has(p, epoch);
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    core::hint::black_box(&MARKER);
    let mut founder = Founder::new(p);
    let realm = founder.realm();
    let cast = Cast::of(&realm.id);
    let part = p.text("part");
    p.ready();
    if part == "restored" {
        // Nothing else of the node gives this program anything now.
        restored(p);
    }
    let mut user = User::new(p, cast, founder);
    match part {
        "" => whole(p, &mut user, realm.epoch),
        "waits" => waits(p, &mut user),
        "again" => again(p, &mut user),
        "killed" => killed(p, &mut user, realm.epoch),
        "undated" => undated(p, &mut user, realm.epoch),
        "short" => {
            user.first(p);
        }
        "held" => {
            held(p, &mut user);
        }
        other => panic!("no part {other}"),
    }
    say!(p, "all of it was as it should be");
    stay()
}

fn whole<'p>(p: &mut Process<'p, '_>, user: &mut User<'p>, epoch: u64) {
    let first = user.first(p);
    let again = user.pad.first_passphrase(NAME, &CODE, &WRONG);
    assert_eq!(again.err(), Some(No::CodeUsed));
    say!(p, "the code works once");

    let opened = user.logs_in(p, 0);
    assert!(!opened.no_date);
    let mut by_ann = user.tokens(p, opened.login);
    user.names.has(p, epoch);
    user.gives(p);
    let (mut thing, number) = user.binds(p, &mut by_ann, "first");
    user.binds(p, &mut by_ann, "next");

    let date = user.buyer.date();
    let mut people = People::new(p);
    let me = people.me(&mut by_ann, date);
    assert!(me.person == user.cast.ann && me.logins == 2);
    let (all, active) = people.accounts(&mut by_ann, date);
    say!(
        p,
        "ann has 2 logins, and the realm {all} accounts, {active} active"
    );

    let wrong = user.pad.log_in(NAME, &WRONG).err();
    let nobody = user.pad.log_in("somebody-else", &PASSPHRASE).err();
    assert_eq!((wrong, nobody), (Some(No::Wrong(0)), Some(No::Wrong(0))));
    say!(p, "a wrong passphrase and a wrong name get the same answer");
    let last = user.logs_in(p, 1);
    assert_eq!(user.pad.log_out(last.login), Ok(()));
    let over = user.access(last.login).err();
    assert_eq!(over, Some(No::Ended(Ending::UNKNOWN)));
    assert!(user.access(first.login).is_ok(), "another login ended too");
    say!(p, "a login that is logged out gives no token");

    // The date has seconds, and a token's end follows from it.
    sleep_ms(1_100);
    let mut newer = user.tokens(p, opened.login);
    let wanted = wanted(user.cast.thing, &READ);
    match user.buyer.renews(&wanted, number, &mut newer) {
        Ok(lasts) => assert_eq!(lasts.number, number),
        Err(e) => panic!("no renewal: {e:?}"),
    }
    assert!(thing.looks().is_ok());
    say!(p, "the session goes on with newer tokens");

    let problem = user.is_rejected(&mut Thief { tokens: &mut newer });
    assert_eq!(problem, TokenProblem::BAD_PROOF);
    say!(p, "stolen tokens are no good without the key");

    let began = now();
    let epoch = user.founder.change(SUSPEND);
    let by = By::ms(WAIT_MS);
    let why = loop {
        let is_there = user.names.epoch(p).is_some_and(|newest| newest >= epoch);
        match thing.looks() {
            Ok(_) => assert!(!is_there, "ann goes on after she was suspended"),
            Err(why) => break why,
        }
        assert!(!by.is_over(), "the new tree never comes");
        sleep_ms(50);
    };
    assert!(is_revoked(why), "her open session: {why:?}");
    let ms = since(began);
    say!(
        p,
        "ann is suspended, and her open session ended after {ms} ms"
    );
    let again = user.buyer.binds(&wanted, &mut newer).err();
    assert_eq!(again, Some("no_such_object"), "she gets another session");
    // The provider reads the tree by itself.
    let by = By::ms(WAIT_MS);
    let why = loop {
        match user.access(opened.login) {
            Ok(_) => assert!(!by.is_over(), "her login never ends"),
            Err(why) => break why,
        }
        sleep_ms(250);
    };
    assert_eq!(why, No::Ended(Ending::PERSON));
    assert_eq!(
        user.access(first.login).err(),
        Some(No::Ended(Ending::PERSON))
    );
    assert_eq!(
        user.pad.log_in(NAME, &PASSPHRASE).err(),
        Some(No::Suspended)
    );
    say!(p, "her logins are over, and she gets no other");
}

/// Tries that are wrong, until they cost a wait. The machine ends at the last
/// line, with no shutdown.
fn waits<'p>(p: &Process<'p, '_>, user: &mut User<'p>) {
    user.first(p);
    for _ in 0..FREE {
        assert_eq!(user.pad.log_in(NAME, &WRONG).err(), Some(No::Wrong(0)));
    }
    for wait in WAITS_S {
        assert_eq!(user.pad.log_in(NAME, &WRONG).err(), Some(No::Wrong(wait)));
        // Not even the right one is checked now.
        match user.pad.log_in(NAME, &PASSPHRASE).err() {
            Some(No::Wait(left)) => {
                assert!((1..=wait).contains(&left), "{left} s are left of {wait}");
                if wait != WAITS_S[2] {
                    sleep_ms(u64::from(left) * 1_000);
                }
            }
            other => panic!("it doesn't wait: {other:?}"),
        }
    }
    let tries = FREE as usize + WAITS_S.len();
    say!(
        p,
        "after {tries} wrong tries the pad waits for {} s",
        WAITS_S[2]
    );
}

/// Logs in with this as soon as the wait is over, and gives what came of it and
/// whether there was a wait.
fn after_the_wait<'p, const N: usize>(
    user: &mut User<'p>,
    typed: &super::secret::Typed<N>,
) -> (Result<Opened, No>, bool) {
    let mut waited = false;
    loop {
        match user.pad.log_in(NAME, typed) {
            Err(No::Wait(left)) => {
                waited = true;
                sleep_ms(u64::from(left) * 1_000);
            }
            other => return (other, waited),
        }
    }
}

/// The next boot of that disk. **The count is still there,** so the next wrong
/// try doubles the wait. The wait itself began again when the provider started,
/// and is over by now if the node took longer than that.
fn again<'p>(p: &Process<'p, '_>, user: &mut User<'p>) {
    let (wrong, waited) = after_the_wait(user, &WRONG);
    assert_eq!(wrong.err(), Some(No::Wrong(2 * WAITS_S[2])));
    let still = if waited { "still there" } else { "over" };
    say!(
        p,
        "the count outlived the hard stop, and the wait was {still}"
    );
    let (opened, waited) = after_the_wait(user, &PASSPHRASE);
    assert!(waited, "a wrong try cost no wait");
    let opened = user.is_ann(opened);
    assert_eq!(opened.wrong_tries, FREE + WAITS_S.len() as u32 + 1);
    say!(
        p,
        "the new passphrase outlived it too, and ann hears of all {} tries",
        opened.wrong_tries
    );
    let used = user.pad.first_passphrase(NAME, &CODE, &WRONG);
    assert_eq!(used.err(), Some(No::CodeUsed));
    say!(p, "and the code is still used up");
}

/// The provider ends, by itself, at each of four points.
fn killed<'p>(p: &mut Process<'p, '_>, user: &mut User<'p>, epoch: u64) {
    // 1. The passphrase is stored, and nobody hears it.
    let lost = user.pad.first_passphrase(NAME, &CODE, &PASSPHRASE);
    assert_eq!(lost.err(), Some(No::Gone));
    // 2. The person types the code again.
    user.pad = Pad::new(p);
    let lost = user.pad.first_passphrase(NAME, &CODE, &PASSPHRASE);
    assert_eq!(lost.err(), Some(No::Gone));
    // 3. Somebody types a wrong passphrase, and never hears that it is wrong.
    user.pad = Pad::new(p);
    let lost = user.pad.log_in(NAME, &WRONG);
    assert_eq!(lost.err(), Some(No::Gone));
    // Of these only the third counts.
    user.pad = Pad::new(p);
    let used = user.pad.first_passphrase(NAME, &CODE, &PASSPHRASE);
    assert_eq!(used.err(), Some(No::CodeUsed));
    say!(p, "the code was used up by the first try");
    let opened = user.logs_in(p, 1);
    say!(p, "the wrong try counts whose answer nobody heard");
    // 4. A login is open.
    let lost = user.pad.renew(opened.login, &user.public, SCOPES);
    assert_eq!(lost.err(), Some(No::Gone));
    user.pad = Pad::new(p);
    let over = user.access(opened.login).err();
    assert_eq!(over, Some(No::Ended(Ending::UNKNOWN)));
    say!(p, "no login outlives the provider");
    let opened = user.logs_in(p, 0);
    let mut by_ann = user.tokens(p, opened.login);
    user.names.has(p, epoch);
    user.gives(p);
    let (mut old, _) = user.binds(p, &mut by_ann, "first");

    say!(p, "the decision point may be killed");
    // Until another run of it answers, whoever is refused hears that they may
    // come again. **How many are refused is chance:** a manager waits a second
    // for the next run, and on a fast machine that may be enough.
    let by = By::ms(WAIT_MS);
    let mut refused = 0;
    while !user.names.is_a_new_run() {
        match user.once(&mut by_ann) {
            Ok(_) => {}
            // It isn't there, or has no tree yet, or its new run doesn't know
            // yet which box is in which.
            Err(NotShown::Call {
                error: "overloaded" | "tree_too_stale" | "no_such_object",
                ..
            }) => refused += 1,
            Err(e) => panic!("without a decision point: {e:?}"),
        }
        assert!(!by.is_over(), "no decision point ends and comes again");
        sleep_ms(100);
    }
    say!(
        p,
        "another decision point answers, and {refused} binds were refused"
    );
    user.names.has(p, epoch);
    user.binds(p, &mut by_ann, "next");
    match old.looks() {
        Ok(_) => say!(p, "the session from before goes on"),
        Err(why) => say!(p, "the session from before ended: {}", why.0),
    }
    assert!(user.access(opened.login).is_ok(), "the login ended with it");
    say!(p, "the login outlived the decision point");
}

/// A node that nobody has told the date.
fn undated<'p>(p: &mut Process<'p, '_>, user: &mut User<'p>, epoch: u64) {
    let opened = user.first(p);
    assert!(opened.no_date, "the node has a date");
    let none = user.access(opened.login).err();
    assert_eq!(none, Some(No::Undated));
    say!(p, "without a date there is a login, and no token");

    let (_, day) = today(&mut Reader::new(p));
    let confirm = |user: &mut User<'p>, seconds, back| {
        let done = user.pad.confirm(opened.login, seconds, now(), back);
        assert_eq!(done, Ok(()), "the date isn't taken");
    };
    // The dates are counted on from here, so no step has the test's own time.
    confirm(user, day, false);
    let mut old = user.tokens(p, opened.login);
    say!(
        p,
        "the administrator confirmed a date, and there is a token"
    );
    user.names.has(p, epoch);
    user.gives(p);
    // The decision point asks for the date every five seconds as long as there
    // is none, and until then a token gives no right.
    let began = now();
    let by = By::ms(WAIT_MS);
    while let Err(e) = user.buyer.binds(&wanted(user.cast.thing, &READ), &mut old) {
        assert_eq!(e, "no_such_object");
        assert!(!by.is_over(), "the decision point never has the date");
        sleep_ms(250);
    }
    let ms = since(began);
    say!(p, "the token is good for a session after {ms} ms");
    user.binds(p, &mut old, "first");

    let later = i64::try_from(user.buyer.date()).unwrap_or(day) + LONGER_THAN_A_TOKEN;
    confirm(user, later, false);
    user.is_over(&mut old);
    say!(p, "a token is over after its ten minutes");
    let mut wrong_date = user.tokens(p, opened.login);
    user.binds(p, &mut wrong_date, "second");

    confirm(user, later - LONGER_THAN_A_TOKEN, true);
    let mut newest = user.tokens(p, opened.login);
    // The manager hears of the key by the tree.
    let by = By::ms(WAIT_MS);
    let ms = loop {
        match user.once(&mut newest) {
            Ok(opened) => break opened.ms,
            Err(e) if by.is_over() => panic!("the new key is never good: {e:?}"),
            _ => sleep_ms(250),
        }
    };
    say!(
        p,
        "after the step back a token by the new key is good: its bind took {ms} ms"
    );
    let problem = user.is_rejected(&mut wrong_date);
    assert_eq!(problem, TokenProblem::UNKNOWN_ISSUER);
    say!(p, "and one of the wrong date isn't");
    // By its own date it would still hold. The manager knows that date once
    // the newest one is over.
    confirm(user, later, false);
    user.is_over(&mut newest);
    let problem = user.is_rejected(&mut wrong_date);
    assert_eq!(problem, TokenProblem::UNKNOWN_ISSUER);
    say!(p, "not even at its own date");
}

/// The disk is in another machine.
fn restored(p: &mut Process<'_, '_>) -> ! {
    let mut pad = Pad::new(p);
    let no = pad.log_in(NAME, &PASSPHRASE);
    assert_eq!(no.err(), Some(No::Restored));
    let no = pad.log_in(NAME, &WRONG);
    assert_eq!(no.err(), Some(No::Restored));
    say!(p, "nobody logs in, since the disk is in another machine");
    say!(p, "all of it was as it should be");
    stay()
}

/// A login that stays open, after a wrong try, with both tokens.
fn held<'p>(p: &Process<'p, '_>, user: &mut User<'p>) {
    let opened = user.first(p);
    let mut tokens = user.tokens(p, opened.login);
    tokens.at(0);
    assert_eq!(user.pad.log_in(NAME, &WRONG).err(), Some(No::Wrong(0)));
    user.logs_in(p, 1);
    // The last message that the provider gets has the code. It refuses it at
    // once, so none of its own calls was written over it.
    let weak = user.pad.first_passphrase(NAME, &CODE, &TOO_SHORT);
    assert!(matches!(weak, Err(No::Other(_))), "a short passphrase");
    say!(p, "a login is open, and the memory may be searched");
    // It stays: the runner ends the node.
    stay()
}
