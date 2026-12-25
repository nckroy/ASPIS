// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tokens, with the realm's real signature, read by the checker that
//! managers use.

mod world;

use aspis_interfaces::aspis::login::v1::types::{Ending, WaitsFor};
use aspis_provider::{
    Caller,
    issue::Token,
    login::Refused,
    numbers::SECOND,
    outside::{Note, Trouble},
};
use aspis_token::{Checker, Login, Now, Thumbprint};
use aspis_tree::record::PrincipalKind;
use world::{
    ADAS, BENS, Call, DAY, MINUTE, NEXT_TOKEN_KEY, PAD, PROGRAM_KEY, Stand, TOKEN_KEY, ada,
    program, public,
};

const SCOPES: &str = "aspis.directory/1/* aspis.pdp/1/@ask";

fn key() -> Vec<u8> {
    public(PROGRAM_KEY).to_bytes().to_vec()
}

fn log_in(stand: &mut Stand) -> u64 {
    stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login
}

fn renew(stand: &mut Stand, login: u64) -> Result<Token, Refused> {
    stand.call(|p| p.renew(&PAD, login, &key(), SCOPES))
}

fn checker() -> Checker {
    let keys = [public(TOKEN_KEY).clone()];
    Checker::new(world::realm().domain, &keys).unwrap()
}

fn date(stand: &Stand) -> u64 {
    let world = stand.world.borrow();
    u64::try_from(world.date.unwrap()).unwrap() + world.now.0 / SECOND
}

#[test]
fn an_access_token_says_who_it_is_and_when_they_typed_their_passphrase() {
    let mut stand = Stand::founded(1);
    let begin = date(&stand);
    let login = log_in(&mut stand);
    stand.wait(3 * 60 * MINUTE);
    let token = renew(&mut stand, login).unwrap();
    let now = date(&stand);
    let read = checker()
        .access_token(token.text.as_bytes(), Now::new(now, 0))
        .unwrap();
    assert_eq!((*read.person(), *read.program()), (ada(), program()));
    assert_eq!(read.scopes().as_str(), SCOPES);
    assert_eq!(read.login(), Login::Passphrase);
    assert_eq!(*read.key(), Thumbprint::of(public(PROGRAM_KEY)));
    assert_eq!((read.end(), token.ends), (now + 600, (now + 600) as i64));
    // Never later than it was, and at most a second or so earlier.
    let typed = read.authenticated();
    assert!((begin - 1..=begin + 1).contains(&typed), "{typed} {begin}");
}

#[test]
fn a_program_gets_a_token_for_its_grants_principal_alone() {
    let mut stand = Stand::founded(1);
    let login = log_in(&mut stand);
    let token = stand
        .call(|p| p.renew_program(&PAD, login, &key()))
        .unwrap();
    let now = date(&stand);
    let read = checker()
        .workload_token(token.text.as_bytes(), Now::new(now, 0))
        .unwrap();
    let uri = format!("spiffe://realm.test/{}", program());
    assert_eq!(read.program().to_string(), uri);
    assert_eq!(
        (read.end(), token.ends),
        (now + 3_600, (now + 3_600) as i64)
    );
    assert_eq!(*read.key(), Thumbprint::of(public(PROGRAM_KEY)));
    // The access token names the same program and the same key.
    let access = renew(&mut stand, login).unwrap();
    let access = checker()
        .access_token(access.text.as_bytes(), Now::new(now, 0))
        .unwrap();
    assert_eq!((access.program(), access.key()), (&program(), read.key()));
    assert_ne!(access.id(), read.id());
}

#[test]
fn who_has_no_such_grant_gets_none() {
    let mut stand = Stand::founded(1);
    for role in [None, Some(0), Some(4), Some(u32::MAX)] {
        let caller = Caller { client: 9, role };
        let login = stand
            .call(|p| p.log_in(&caller, "ada", ADAS))
            .unwrap()
            .login;
        let done = stand.call(|p| p.renew(&caller, login, &key(), SCOPES));
        assert_eq!(done, Err(Refused::NotAProgram));
        let done = stand.call(|p| p.renew_program(&caller, login, &key()));
        assert_eq!(done, Err(Refused::NotAProgram));
        stand.call(|p| p.log_out(&caller, login));
    }
    // The grant's principal has to be a service that may act.
    let login = log_in(&mut stand);
    for change in [0, 1] {
        let mut copy = stand.world.borrow().flat.as_ref().clone();
        if change == 0 {
            copy.revoke_id(&program());
        } else {
            copy.put(world::person_record(
                program(),
                Some("p"),
                PrincipalKind::PERSON,
                &[],
            ));
        }
        stand.tree(|tree| std::mem::swap(tree, &mut copy));
        assert_eq!(renew(&mut stand, login), Err(Refused::NotAProgram));
        stand.tree(|tree| std::mem::swap(tree, &mut copy));
    }
}

/// Whatever is refused is refused before the realm's key signs anything.
#[test]
fn nothing_is_signed_that_is_refused() {
    let mut stand = Stand::founded(1);
    let login = log_in(&mut stand);
    let long = format!("aspis.pdp/1/@ask {}", "a.b/1/c ".repeat(64));
    for scopes in [
        "",
        " ",
        "no scope",
        "aspis.pdp/1/@ask  aspis.pdp/1/@ask",
        &long,
    ] {
        let (done, calls) = stand.watch(|p| p.renew(&PAD, login, &key(), scopes));
        assert_eq!(done, Err(Refused::BadScopes), "{scopes}");
        assert!(!calls.contains(&Call::Sign));
    }
    let mut short = key();
    short.pop();
    let realms = public(TOKEN_KEY).to_bytes().to_vec();
    for bad in [&[][..], &short, &[0; 2_350], &realms] {
        let (done, calls) = stand.watch(|p| p.renew(&PAD, login, bad, SCOPES));
        assert_eq!(done, Err(Refused::BadKey));
        assert!(!calls.contains(&Call::Sign));
        let done = stand.call(|p| p.renew_program(&PAD, login, bad));
        assert_eq!(done, Err(Refused::BadKey));
    }
    for caller in [Caller { client: 7, ..PAD }, PAD] {
        let number = if caller == PAD { login ^ 4 } else { login };
        let (done, calls) = stand.watch(|p| p.renew(&caller, number, &key(), SCOPES));
        assert_eq!(done, Err(Refused::Ended(Ending::UNKNOWN)));
        assert!(!calls.contains(&Call::Sign));
    }
    stand.world.borrow_mut().restored = true;
    let (done, calls) = stand.watch(|p| p.renew(&PAD, login, &key(), SCOPES));
    assert_eq!(
        (done, calls),
        (Err(Refused::Restored), vec![Call::IsRestored])
    );
}

#[test]
fn no_token_without_a_date() {
    let mut stand = Stand::founded(1);
    stand.world.borrow_mut().date = None;
    let opened = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    let ask = opened.ask.unwrap();
    assert_eq!(renew(&mut stand, opened.login), Err(Refused::NoDate));
    let done = stand.call(|p| p.renew_program(&PAD, opened.login, &key()));
    assert_eq!(done, Err(Refused::NoDate));
    // Nor with one before 1970.
    stand.world.borrow_mut().date = Some(-1_000_000);
    assert_eq!(renew(&mut stand, opened.login), Err(Refused::NoDate));
    // Once the administrator has confirmed it, there is one, and it says that
    // the passphrase was typed before that.
    stand.world.borrow_mut().date = None;
    stand
        .call(|p| p.confirm_time(&PAD, opened.login, ask.time.unwrap(), ask.at, false))
        .unwrap();
    stand.wait(30 * SECOND);
    let token = renew(&mut stand, opened.login).unwrap();
    let now = date(&stand);
    let read = checker()
        .access_token(token.text.as_bytes(), Now::new(now, 0))
        .unwrap();
    let ago = now - read.authenticated();
    assert!((30..=32).contains(&ago), "{ago}");
}

/// Nobody gets a token who isn't active, and the tree is looked at each time:
/// also while the key service signs.
#[test]
fn no_token_for_somebody_who_is_not_active() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let login = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap().login;
    assert!(renew(&mut stand, login).is_ok());
    stand.world.borrow_mut().during_sign = Some(Box::new(move |world| {
        world.tree_now().revoke_id(&ben);
    }));
    let (done, calls) = stand.watch(|p| p.renew(&PAD, login, &key(), SCOPES));
    assert_eq!(done, Err(Refused::Ended(Ending::PERSON)));
    assert!(calls.contains(&Call::Sign));
    let (done, calls) = stand.watch(|p| p.renew(&PAD, login, &key(), SCOPES));
    assert_eq!(done, Err(Refused::Ended(Ending::PERSON)));
    assert!(!calls.contains(&Call::Sign));
    // Nor from a tree that nothing may be decided on.
    let login = log_in(&mut stand);
    stand.world.borrow_mut().tree_is_fresh = false;
    let done = renew(&mut stand, login);
    assert_eq!(done, Err(Refused::NotNow(WaitsFor::TREE)));
}

/// No token outlives the 24 hours of the login.
#[test]
fn the_last_token_ends_with_the_login() {
    let mut stand = Stand::founded(1);
    let login = log_in(&mut stand);
    stand.wait(DAY - 60 * SECOND);
    let token = renew(&mut stand, login).unwrap();
    let left = token.ends - date(&stand) as i64;
    assert!((55..=60).contains(&left), "{left}");
    stand.wait(60 * SECOND);
    let done = renew(&mut stand, login);
    assert_eq!(done, Err(Refused::Ended(Ending::TOO_OLD)));
}

/// A key that isn't in the tree makes no token, and a wrong signature none
/// either: nobody would take them.
#[test]
fn only_the_realms_own_key_makes_a_token() {
    let mut stand = Stand::founded(1);
    let login = log_in(&mut stand);
    let not_now = Err(Refused::NotNow(WaitsFor::KEYS));
    stand.world.borrow_mut().key = NEXT_TOKEN_KEY;
    let (done, calls) = stand.watch(|p| p.renew(&PAD, login, &key(), SCOPES));
    assert_eq!(done, not_now);
    assert!(!calls.contains(&Call::Sign));
    assert_eq!(stand.last_note(), Note::Trouble(Trouble::OtherKey));
    // Once it is in one of the slots it is good.
    stand.tree(|tree| {
        tree.put(world::token_key(2, NEXT_TOKEN_KEY));
    });
    assert!(renew(&mut stand, login).is_ok());
    // It changes between the two calls.
    stand.world.borrow_mut().during_sign = Some(Box::new(|w| w.key = TOKEN_KEY));
    assert_eq!(renew(&mut stand, login), not_now);
    stand.world.borrow_mut().signs = false;
    assert_eq!(renew(&mut stand, login), not_now);
    assert_eq!(stand.last_note(), Note::Trouble(Trouble::Keys));
}
