// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No passphrase, code, key, hash or typed name is in any line for the log,
//! any answer or any `Debug` text. That the buffers are cleared is
//! `login_secrets`' to show, in `crates/rt/tests/`, since it takes `unsafe`
//! code.

mod world;

use aspis_object_id::ObjectId;
use aspis_provider::{outside::Note, rows::SLOTS};
use world::{ADAS, BAD, BENS, NEW, PAD, PROGRAM_KEY, Stand, ada, first_code, public};

/// What somebody types into the name's line by mistake.
const TYPED: &str = "Quite-A-Different Saying 77";

/// The ways in which octets show in a text: as they are, in hexadecimal, and
/// as a list of numbers.
fn shown(text: &str, secret: &[u8]) -> bool {
    let text = text.to_lowercase();
    secret.windows(8).any(|w| {
        let list = |form: fn(&u8) -> String, between: &str| {
            w.iter().map(form).collect::<Vec<_>>().join(between)
        };
        let plain = String::from_utf8_lossy(w).to_lowercase();
        text.contains(&plain)
            || text.contains(&list(|o| format!("{o:02x}"), ""))
            || text.contains(&list(|o| format!("{o:02x}"), " "))
            || text.contains(&list(|o| format!("{o}"), ", "))
    })
}

#[test]
fn the_search_finds_one() {
    let secret = b"abc-DEF-123";
    for text in [
        format!("{secret:?}"),
        "a line with ABC-def-123 in it".to_owned(),
        "6162632d4445462d".to_owned(),
        "61 62 63 2D 44 45 46 2D".to_owned(),
    ] {
        assert!(shown(&text, secret), "{text}");
    }
    assert!(!shown("Person(..), abc-D", secret));
}

#[test]
fn nothing_secret_is_ever_said() {
    let mut said = Vec::new();
    let mut stand = Stand::founded(1);
    let mut secrets: Vec<Vec<u8>> = [ADAS, BENS, NEW, BAD, TYPED]
        .iter()
        .map(|text| text.as_bytes().to_vec())
        .collect();
    let mut code = |code: &aspis_ceremony::code::Code, person: &ObjectId| {
        secrets.push(code.text().as_str().into());
        secrets.push(code.text().as_str().replace('-', "").into());
        secrets.push(code.hash(person).to_vec());
    };
    code(&first_code(), &ada());

    // Every call, in ways that work and in ways that don't.
    let made = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
    said.push(format!("{made:?}"));
    code(&made.code, &made.person);
    let typed = made.code.text().as_str().to_owned();
    for (name, code) in [
        ("ben", BAD),
        (TYPED, typed.as_str()),
        ("ben", &typed),
        ("ben", &typed),
    ] {
        let done = stand.call(|p| p.first_passphrase(&PAD, name, code, BENS));
        said.push(format!("{done:?}"));
    }
    for (name, phrase) in [(TYPED, BAD), ("ben", BAD), ("ben", TYPED), ("ben", BENS)] {
        for _ in 0..3 {
            let done = stand.call(|p| p.log_in(&PAD, name, phrase));
            said.push(format!("{done:?}"));
        }
    }
    let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
    for (old, new) in [(BAD, NEW), (ADAS, "short"), (ADAS, NEW)] {
        let done = stand.call(|p| p.change_passphrase(&PAD, login, old, new));
        said.push(format!("{done:?}"));
    }
    let key = public(PROGRAM_KEY).to_bytes();
    let token = stand
        .call(|p| p.renew(&PAD, login, &key[..], "aspis.pdp/1/@ask"))
        .unwrap();
    said.push(format!("{token:?}"));
    said.push(format!(
        "{:?}",
        stand.call(|p| p.make_code(&ada(), &made.person))
    ));
    said.push(format!(
        "{:?}",
        stand.call(|p| p.create_person(&ada(), TYPED))
    ));
    said.push(format!(
        "{:?}",
        stand.call(|p| p.create_group(&ada(), "a\nb"))
    ));
    said.push(format!("{:?}", stand.call(|p| p.logins(&ada(), 0))));
    said.push(format!("{:?}", stand.call(|p| p.accounts(&ada(), None))));
    said.push(format!("{:?}", stand.call(|p| p.me(&ada(), None))));
    said.push(format!("{:?}", stand.provider));
    said.push(format!("{:?}", stand.provider.rows()));

    // What is handed to the store.
    for n in 0..SLOTS {
        let write = stand.provider.rows().get(n).write(n);
        said.push(format!("{write:?}"));
    }

    let world = stand.world.borrow();
    for note in &world.notes {
        said.push(format!("{note} {note:?}"));
    }
    assert!(world.notes.len() > 10);
    // What is stored: every row's record is a secret here, the key too.
    for (_, row) in world.people() {
        if let Some(aspis_interfaces::aspis::people::v1::types::Credential::Passphrase(p)) =
            row.credential
        {
            secrets.push(p.hash.iter().collect());
            secrets.push(p.salt.iter().collect());
        }
    }
    for (_, row) in world.unknown() {
        secrets.push(row.name.iter().collect());
    }
    secrets.push(world.pad().key.iter().collect());
    secrets.push(token.text.as_bytes()[..60].to_vec());
    assert!(secrets.len() > 14);
    for text in &said {
        for secret in &secrets {
            assert!(!shown(text, secret), "{text} shows {secret:?}");
        }
    }
    // Nor is any of what was typed in the store.
    for typed in [ADAS, BENS, NEW, BAD, TYPED, &typed] {
        let typed = typed.as_bytes();
        assert!(!world.store.windows(typed.len()).any(|w| w == typed));
    }
}

/// Each line for the log has a text of its own, on one line.
#[test]
fn every_note_reads_as_a_line() {
    use aspis_provider::outside::Trouble;
    let (who, by) = (ada(), world::helpers());
    let troubles = [
        Trouble::Storage,
        Trouble::Authorization,
        Trouble::NoSpace,
        Trouble::Fault,
        Trouble::Keys,
        Trouble::OtherKey,
        Trouble::Policy,
        Trouble::Entropy,
        Trouble::TimeService,
        Trouble::Memory,
        Trouble::Tree,
    ];
    let notes = [
        Note::Serves(3),
        Note::NotFounded,
        Note::DamagedSlot(9),
        Note::OldSlot(9),
        Note::LoggedIn(who, 0),
        Note::LoggedIn(who, 1),
        Note::LoggedIn(who, 2),
        Note::CodeUsed(who, 0),
        Note::Wrong(Some(who), 4),
        Note::Wrong(None, 4),
        Note::CodeCameAgain(who),
        Note::PassphraseChanged(who),
        Note::CodeMade(who, by),
        Note::Made(who),
        Note::Suspended(who),
        Note::Resumed(who),
        Note::Removed(who),
        Note::GroupMade(by),
        Note::GroupRemoved(by),
        Note::Joined(who, by),
        Note::Left(who, by),
        Note::TimeConfirmed(who, false),
        Note::TimeConfirmed(who, true),
    ];
    let notes = notes.into_iter().chain(troubles.map(Note::Trouble));
    let mut texts: Vec<_> = notes.map(|note| note.to_string()).collect();
    for text in &texts {
        assert!(!text.is_empty() && text.len() < 200 && !text.contains('\n'));
    }
    let count = texts.len();
    texts.sort();
    texts.dedup();
    assert_eq!(texts.len(), count);
}
