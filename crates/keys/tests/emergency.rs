// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The emergency key (ADR 0098, rule 3), from the root key's session to the
//! slot. **What must never be is a slot with an emergency key that no saved
//! file opens,** or a realm that was certified as if it had one.

mod common;

use aspis_keys::service::{Client, ManageError, Phase, ROOT_LIFE, RootError, WaitsFor, Which};
use aspis_keys::world::{Note, SECOND};
use aspis_keys::{EmergencyDigest, Purpose, RecoveryKey, RootFile, Slot};
use common::model::*;
use common::{REALM, about_root};

const NOW: i64 = 1_800_000_000;
const US: Client = Client(1);
const UNKNOWN: EmergencyDigest = [0x55; 32];
const NO_EMERGENCY: ManageError = ManageError::NoEmergency;

/// A service that serves, with an operational key and a spare, and no realm.
fn ready(seed: u64) -> (World, Service) {
    let world = World::new(seed);
    let mut keys = world.start(true);
    settle(&mut keys);
    (world, keys)
}

/// The same after a root key was made, saved, checked and ended.
fn left(seed: u64) -> (World, Service, Saved) {
    let (world, mut keys) = ready(seed);
    let saved = session(&mut keys);
    (world, keys, saved)
}

fn session(keys: &mut Service) -> Saved {
    let saved = save_root(keys, US, about_root()).unwrap();
    keys.end_root(US).unwrap();
    saved
}

fn certify(keys: &mut Service, digest: Option<&EmergencyDigest>) -> Result<Vec<u8>, ManageError> {
    keys.certify_node(REALM, NOW, digest, Which::Operational)
}

fn slot(world: &World) -> Slot {
    world.see().disk.slot().unwrap()
}

/// The digest of the key that is on the disk.
fn stored(world: &World) -> Option<EmergencyDigest> {
    slot(world).emergency.map(|e| *e.key.digest())
}

/// How often the slot was written since operation `ops`.
fn writes(world: &World, ops: usize) -> usize {
    let see = world.see();
    let trace = &see.trace[ops..];
    trace.iter().filter(|op| **op == Op::Replace).count()
}

/// What the log says of another emergency key.
fn others(world: &World) -> Vec<Note> {
    let see = world.see();
    let other = |note: &&Note| matches!(note, Note::OtherEmergency { .. });
    see.notes.iter().filter(other).copied().collect()
}

fn next_boot(world: &World, keys: Service) -> Service {
    drop(keys);
    world.reboot();
    let mut keys = world.start(true);
    settle(&mut keys);
    keys
}

/// The saved file and its recovery key open what is encrypted to the slot's
/// key: the emergency secret in the file is that key's private half.
fn opens(saved: &Saved, slot: &Slot) -> bool {
    let recovery = RecoveryKey::new(&saved.recovery).unwrap();
    let secrets = RootFile::read(&saved.file).unwrap().open(&recovery);
    let secret = secrets.unwrap().emergency.secret_key().unwrap();
    let key = slot.emergency.as_ref().unwrap();
    let public = aspis_crypto::xwing::XWingPublicKey::from_bytes(key.key.octets()).unwrap();
    let (ciphertext, shared) = public.encapsulate(&[7; 64]).unwrap();
    let opened = secret.decapsulate(&ciphertext).unwrap();
    opened.as_bytes() == shared.as_bytes()
}

// ---- The way into the slot ----------------------------------------------------

/// The realm and the key come in one write, and what the file holds opens
/// what is encrypted to the key.
#[test]
fn the_key_is_stored_with_the_realm() {
    let (world, mut keys, saved) = left(1);
    assert_eq!((keys.status().emergency, stored(&world)), (None, None));
    assert_eq!(slot(&world).realm, None);
    let (ops, changes) = (world.see().ops, world.see().changes);
    let certificate = certify(&mut keys, Some(&saved.emergency)).unwrap();
    assert_eq!(writes(&world, ops), 1);
    assert_eq!(world.see().changes, changes + 1, "the watchers hear once");
    let slot = slot(&world);
    assert_eq!(slot.realm.as_ref().unwrap().as_str(), REALM);
    assert_eq!(
        *slot.emergency.as_ref().unwrap().key.digest(),
        saved.emergency
    );
    assert!(opens(&saved, &slot));
    assert_eq!(keys.status().emergency, Some(saved.emergency));
    let operational = keys.bind(Purpose::Operational).unwrap();
    let public = keys.public_key(&operational).unwrap().to_vec();
    assert!(certificate == cheap_certificate(slot.public_key(), &public, REALM));

    // A repeat, whose first answer may have been lost, writes nothing, before
    // a start and after one, when the service has nothing left of the session.
    for n in 0..3 {
        let ops = world.see().ops;
        certify(&mut keys, Some(&saved.emergency)).unwrap();
        certify(&mut keys, None).unwrap();
        assert_eq!(writes(&world, ops), 0, "repeat {n}");
        keys = next_boot(&world, keys);
        assert_eq!(keys.status().emergency, Some(saved.emergency));
    }
    // `status` has none while it has no node.
    keys.clear();
    assert_eq!(keys.status().emergency, None);
}

/// A digest that nobody made signs nothing and stores nothing, at whatever
/// point it comes.
#[test]
fn an_unknown_digest_changes_nothing() {
    let (world, mut keys) = ready(2);
    let refused = |world: &World, keys: &mut Service, what: &str| {
        let (ops, disk) = (world.see().ops, world.see().disk.clone());
        for digest in [UNKNOWN, [0; 32]] {
            let got = certify(keys, Some(&digest));
            assert_eq!(got, Err(NO_EMERGENCY), "{what}");
        }
        assert_eq!(world.see().ops, ops, "{what}: nobody was asked");
        assert!(world.see().disk == disk, "{what}");
    };
    refused(&world, &mut keys, "before any root key");
    let saved = session(&mut keys);
    refused(&world, &mut keys, "after a session");
    let mut near = saved.emergency;
    near[31] ^= 1;
    assert_eq!(certify(&mut keys, Some(&near)), Err(NO_EMERGENCY));
    // Another realm or no realm is refused first, as without a digest.
    let bad = keys.certify_node("test", NOW, Some(&UNKNOWN), Which::Operational);
    assert_eq!(bad, Err(ManageError::BadRealm));

    certify(&mut keys, Some(&saved.emergency)).unwrap();
    refused(&world, &mut keys, "with one that is stored");
    assert_eq!(stored(&world), Some(saved.emergency));
    let other = keys.certify_node(
        "other.test",
        NOW,
        Some(&saved.emergency),
        Which::Operational,
    );
    assert_eq!(other, Err(ManageError::OtherRealm));
}

/// Without a digest the slot keeps what it has: none, though the service has
/// one in memory, or the one that is stored.
#[test]
fn no_digest_changes_nothing() {
    let (world, mut keys, saved) = left(3);
    certify(&mut keys, None).unwrap();
    assert_eq!(slot(&world).realm.unwrap().as_str(), REALM);
    assert_eq!(stored(&world), None);
    // The realm is there already, and the key joins it in one write.
    let ops = world.see().ops;
    certify(&mut keys, Some(&saved.emergency)).unwrap();
    assert_eq!(writes(&world, ops), 1);
    assert_eq!(stored(&world), Some(saved.emergency));
    assert!(opens(&saved, &slot(&world)));
    certify(&mut keys, None).unwrap();
    assert_eq!(stored(&world), Some(saved.emergency));
}

/// A second run of the ceremony for the same realm makes another root key.
/// Its emergency key takes the first one's place.
#[test]
fn a_second_run_for_the_same_realm() {
    let (world, mut keys, first) = left(4);
    certify(&mut keys, Some(&first.emergency)).unwrap();
    settle(&mut keys);
    let second = session(&mut keys);
    assert_ne!(first.emergency, second.emergency);
    // The one that is stored is still an answer, and changes nothing.
    let ops = world.see().ops;
    certify(&mut keys, Some(&first.emergency)).unwrap();
    assert_eq!(
        (writes(&world, ops), stored(&world)),
        (0, Some(first.emergency))
    );
    certify(&mut keys, Some(&second.emergency)).unwrap();
    assert_eq!(
        (writes(&world, ops), stored(&world)),
        (1, Some(second.emergency))
    );
    let slot = slot(&world);
    assert!(opens(&second, &slot) && !opens(&first, &slot));
    // The first is nowhere now, and the log says it once.
    let gone = certify(&mut keys, Some(&first.emergency));
    assert_eq!(gone, Err(NO_EMERGENCY));
    let (was, is) = (first.emergency, Some(second.emergency));
    assert_eq!(others(&world), [Note::OtherEmergency { was, is }]);
    let keys = next_boot(&world, keys);
    assert_eq!(keys.status().emergency, Some(second.emergency));
}

/// A new identity of the node takes the key over, though it has no realm yet.
/// Copies are encrypted to it meanwhile, and the realm's file opens them.
#[test]
fn a_new_identity_keeps_the_key() {
    let (world, mut keys, saved) = left(5);
    certify(&mut keys, Some(&saved.emergency)).unwrap();
    let node = keys.status().node;
    for n in 0..3u8 {
        drop(keys);
        world.reboot();
        world.sim().serial = Some(vec![b'A' + n]);
        keys = world.start(true);
        settle(&mut keys);
        assert_ne!(keys.status().node, node);
        assert_eq!(keys.status().emergency, Some(saved.emergency));
        assert_eq!(slot(&world).realm, None);
        assert!(opens(&saved, &slot(&world)), "identity {n}");
        // The ceremony that brings it back into the realm names it, and no
        // root key's session is needed for that.
        if n == 1 {
            certify(&mut keys, Some(&saved.emergency)).unwrap();
        }
    }
    // Or it names none, as a renewal does.
    certify(&mut keys, None).unwrap();
    assert!(opens(&saved, &slot(&world)));
    assert_eq!(others(&world), []);
}

/// A node of one realm that takes a new identity and joins another realm: a
/// disk that was given away, or a copy of one. **The first realm's people have
/// the first key's secret,** so nothing of the second realm is for that key.
#[test]
fn another_realm_never_gets_the_key() {
    const OTHER: &str = "other.test";
    for crash in [None, Some(false), Some(true)] {
        let (world, mut keys, first) = left(6);
        certify(&mut keys, Some(&first.emergency)).unwrap();
        world.sim().serial = Some(b"ANOTHER".to_vec());
        keys = next_boot(&world, keys);
        assert_eq!(slot(&world).realm, None);
        // Until it joins, it is the first realm's node still.
        assert_eq!(keys.status().emergency, Some(first.emergency));

        // The key that is stored can't be named for another realm either.
        let disk = world.see().disk.clone();
        let named = keys.certify_node(OTHER, NOW, Some(&first.emergency), Which::Operational);
        assert_eq!(named, Err(NO_EMERGENCY));
        assert!(world.see().disk == disk);
        assert_eq!(others(&world), []);

        // Without a digest it goes, with the write of the realm.
        if let Some(made) = crash {
            // Nobody answers for the write, and the client asks again.
            let mut armed = true;
            world.sim().trouble = Some(Box::new(move |op| {
                (op == Op::Replace && std::mem::take(&mut armed)).then_some(Trouble::Never { made })
            }));
            let got = keys.certify_node(OTHER, NOW, None, Which::Operational);
            assert_eq!(got, Err(ManageError::Unfinished), "{made}");
            world.sim().trouble = None;
            world.sim().now += 700 * SECOND;
        }
        let ops = world.see().ops;
        keys.certify_node(OTHER, NOW, None, Which::Operational)
            .unwrap();
        assert_eq!(writes(&world, ops), usize::from(crash != Some(true)));
        assert_eq!(slot(&world).realm.unwrap().as_str(), OTHER);
        assert_eq!((stored(&world), keys.status().emergency), (None, None));
        let was = first.emergency;
        assert_eq!(others(&world), [Note::OtherEmergency { was, is: None }]);

        // The second realm's own comes from a root key's session.
        settle(&mut keys);
        let second = session(&mut keys);
        keys.certify_node(OTHER, NOW, Some(&second.emergency), Which::Operational)
            .unwrap();
        let has = slot(&world);
        assert!(opens(&second, &has) && !opens(&first, &has));
        assert_eq!(has.emergency.unwrap().realm.as_str(), OTHER);
        assert_eq!(others(&world).len(), 1, "it had none");
    }
}

/// Whoever has a session of the root key and one that certifies can put a key
/// of their own into the slot, with a file that the realm's root didn't make:
/// the service doesn't know the root. **The log says so.**
#[test]
fn a_file_from_elsewhere_is_told() {
    let (_, _, foreign) = left(7);
    let (world, mut keys, ours) = left(8);
    certify(&mut keys, Some(&ours.emergency)).unwrap();
    let mut keys = next_boot(&world, keys);
    let named = certify(&mut keys, Some(&foreign.emergency));
    assert_eq!(named, Err(NO_EMERGENCY), "by a digest alone");
    for (n, piece) in foreign.file.chunks(768).enumerate() {
        keys.fill_root(US, (n * 768) as u16, piece).unwrap();
    }
    let len = foreign.file.len() as u16;
    keys.open_root(US, len, &foreign.recovery).unwrap();
    keys.end_root(US).unwrap();
    assert_eq!(others(&world), []);
    certify(&mut keys, Some(&foreign.emergency)).unwrap();
    assert!(opens(&foreign, &slot(&world)));
    let (was, is) = (ours.emergency, Some(foreign.emergency));
    assert_eq!(others(&world), [Note::OtherEmergency { was, is }]);
}

// ---- What a session leaves ------------------------------------------------------

/// `end` of a saved key alone leaves the emergency key: no other end of a
/// session does.
#[test]
fn no_other_end_leaves_the_key() {
    type End = fn(&World, &mut Service);
    let ends: [(&str, End); 4] = [
        ("no session left", |_, keys| keys.root_client_left(US)),
        ("3 hours", |world, keys| {
            world.sim().now += ROOT_LIFE;
            assert_eq!(keys.end_root(US), Ok(()));
        }),
        ("a resume", |world, keys| {
            world.sim().resume();
            assert_eq!(keys.end_root(US), Ok(()));
        }),
        ("the client's end without a check", |_, keys| {
            keys.seal_root(US).unwrap();
            assert_eq!(keys.end_root(US), Err(RootError::Unchecked));
            keys.root_client_left(US);
        }),
    ];
    for (n, (how, end)) in ends.into_iter().enumerate() {
        let (world, mut keys) = ready(10 + n as u64);
        let saved = save_root(&mut keys, US, about_root()).unwrap();
        // While the root key is there, nothing is certified at all.
        let waits = Err(ManageError::NotNow(WaitsFor::RootKey));
        assert_eq!(certify(&mut keys, Some(&saved.emergency)), waits, "{how}");
        end(&world, &mut keys);
        world.sim().now += 2 * SECOND;
        let got = certify(&mut keys, Some(&saved.emergency));
        assert_eq!(got, Err(NO_EMERGENCY), "{how}");
        assert_eq!((slot(&world).realm, stored(&world)), (None, None));
    }
}

/// What is left stays until another `end`: through a repeat of `end`, whose
/// first answer may have been lost, a session that only stages, a session
/// that is given up, and a resume.
#[test]
fn what_is_left_stays() {
    type Between = fn(&World, &mut Service, &Saved);
    let things: [(&str, Between); 5] = [
        ("a repeat", |_, keys, _| {
            for _ in 0..2 {
                assert_eq!(keys.end_root(US), Ok(()));
            }
        }),
        ("a staging area", |_, keys, saved| {
            keys.fill_root(US, 0, &saved.file[..700]).unwrap();
            assert_eq!(keys.end_root(US), Ok(()));
        }),
        ("a key that is given up", |_, keys, _| {
            settle(keys);
            keys.make_root(US, about_root()).unwrap();
            assert_eq!(keys.end_root(US), Err(RootError::Unchecked));
            keys.root_client_left(US);
        }),
        ("a resume", |world, keys, _| {
            world.sim().resume();
            keys.work();
            world.sim().now += 2 * SECOND;
        }),
        ("the service's own work", |_, keys, _| {
            for _ in 0..50 {
                turn(keys);
            }
        }),
    ];
    for (n, (how, between)) in things.into_iter().enumerate() {
        let (world, mut keys, saved) = left(20 + n as u64);
        between(&world, &mut keys, &saved);
        assert!(certify(&mut keys, Some(&saved.emergency)).is_ok(), "{how}");
        assert!(opens(&saved, &slot(&world)), "{how}");
    }
}

/// The file that is opened again has the same key, also in another run of the
/// service, which can then store it.
#[test]
fn an_opened_file_brings_the_key_back() {
    let (world, keys, saved) = left(30);
    let mut keys = next_boot(&world, keys);
    assert_eq!(
        certify(&mut keys, Some(&saved.emergency)),
        Err(NO_EMERGENCY)
    );
    for (n, piece) in saved.file.chunks(768).enumerate() {
        keys.fill_root(US, (n * 768) as u16, piece).unwrap();
    }
    let len = saved.file.len() as u16;
    for _ in 0..2 {
        let opened = keys.open_root(US, len, &saved.recovery).unwrap();
        assert_eq!(opened.public_key, saved.public);
        assert_eq!(*opened.emergency, saved.emergency);
    }
    keys.end_root(US).unwrap();
    certify(&mut keys, Some(&saved.emergency)).unwrap();
    assert!(opens(&saved, &slot(&world)));
}

/// The secret takes physical entropy, is never one that nobody filled in, and
/// is another for each root key.
#[test]
fn the_secret_is_drawn_from_physical_entropy() {
    let (world, mut keys) = ready(31);
    let make = |keys: &mut Service| keys.make_root(US, about_root()).map(|m| *m.emergency);
    let entropy = Err(RootError::NotNow(WaitsFor::Entropy));
    world.sim().physical = false;
    assert_eq!(make(&mut keys), entropy);
    world.sim().physical = true;
    world.sim().zeros = 3;
    assert_eq!(make(&mut keys), entropy);
    // The spare is still there for the next try.
    assert!(keys.status().spare && !keys.status().root_key);
    world.sim().zeros = 2;
    let ops = world.see().trace.len();
    let first = make(&mut keys).unwrap();
    assert_eq!(world.see().trace[ops..], [Op::GeneratePr(32); 3]);
    assert_eq!(make(&mut keys), Ok(first), "a repeat");
    keys.root_client_left(US);
    settle(&mut keys);
    assert_ne!(make(&mut keys).unwrap(), first);
}

// ---- A service that is started anew ----------------------------------------------

/// The service is started again between the `end` of the root key's session
/// and `certify_node`. The key is lost: nothing is signed, nothing is stored,
/// and there is no realm.
#[test]
fn a_new_start_between_end_and_certify_node() {
    for reboot in [false, true] {
        let (world, keys, saved) = left(40);
        drop(keys);
        if reboot {
            world.reboot();
        }
        let mut keys = world.start(reboot);
        settle(&mut keys);
        let disk = world.see().disk.clone();
        for _ in 0..2 {
            let got = certify(&mut keys, Some(&saved.emergency));
            assert_eq!(got, Err(NO_EMERGENCY), "{reboot}");
        }
        assert!(world.see().disk == disk);
        assert_eq!((slot(&world).realm, stored(&world)), (None, None));
        assert_eq!(keys.status().emergency, None);
        // The run begins again, with another root key.
        let again = session(&mut keys);
        certify(&mut keys, Some(&again.emergency)).unwrap();
        assert!(opens(&again, &slot(&world)) && !opens(&saved, &slot(&world)));
    }
}

/// The calls from `make` to the certificate.
const CALLS: usize = 7;

/// Makes the first `n` calls of a founding. What was saved before the crash
/// is in `saved`.
fn found(keys: &mut Service, n: usize, saved: &mut Option<Saved>) {
    let mut digest = UNKNOWN;
    let mut file = Vec::new();
    let mut recovery = [0; 32];
    for call in 0..n {
        match call {
            0 => {
                let made = keys.make_root(US, about_root()).unwrap();
                digest = *made.emergency;
            }
            1 => keys.seal_root(US).unwrap(),
            2 => file = keys.sealed_root(US).unwrap().to_vec(),
            3 => {
                recovery = *keys.root_recovery(US).unwrap();
                *saved = Some(Saved {
                    public: Vec::new(),
                    emergency: digest,
                    file: file.clone(),
                    recovery,
                });
            }
            4 => {
                for (n, piece) in file.chunks(768).enumerate() {
                    keys.fill_root(US, (n * 768) as u16, piece).unwrap();
                }
                let len = file.len() as u16;
                keys.check_root(US, len, &recovery).unwrap();
            }
            5 => keys.end_root(US).unwrap(),
            _ => {
                certify(keys, Some(&digest)).unwrap();
            }
        }
    }
}

/// After a crash there is no realm and no key, or both, and then the saved
/// file opens what is encrypted to the key. True if both are there.
fn is_whole(world: &World, saved: Option<&Saved>, at: &str) -> bool {
    let slot = slot(world);
    assert_eq!(slot.realm.is_some(), slot.emergency.is_some(), "{at}");
    if slot.emergency.is_some() {
        assert!(opens(saved.expect(at), &slot), "{at}");
    }
    slot.realm.is_some()
}

/// A new start after each call, and at each operation inside them. The next
/// run of the service goes on with what is there: a repeat of the last call
/// either finds the key stored, or is refused.
#[test]
fn a_new_start_at_every_step() {
    for calls in 0..=CALLS {
        for reboot in [false, true] {
            let (world, mut keys) = ready(41);
            let mut saved = None;
            found(&mut keys, calls, &mut saved);
            drop(keys);
            if reboot {
                world.reboot();
            }
            let mut keys = world.start(reboot);
            settle(&mut keys);
            let at = format!("after {calls} calls, {reboot}");
            assert_eq!(is_whole(&world, saved.as_ref(), &at), calls == CALLS);
            assert!(!keys.status().root_key, "{at}");
            let Some(saved) = saved else { continue };
            let again = certify(&mut keys, Some(&saved.emergency)).map(drop);
            let want = if calls == CALLS {
                Ok(())
            } else {
                Err(NO_EMERGENCY)
            };
            assert_eq!(again, want, "{at}");
        }
    }

    let (mut whole, mut not) = (0, 0);
    for when in [When::Before, When::Half, When::After] {
        let mut op = 1;
        loop {
            assert!(op < 100, "it never ends");
            let (world, mut keys) = ready(41);
            let at = world.see().ops + op;
            world.sim().crash_at = Some((at, when));
            let mut saved = None;
            if crashes(|| found(&mut keys, CALLS, &mut saved)).is_ok() {
                break;
            }
            let last = *world.see().trace.last().unwrap();
            let at = format!("{when:?} operation {op}, {last:?}");
            let mut keys = next_boot(&world, keys);
            let is = is_whole(&world, saved.as_ref(), &at);
            if let Some(saved) = &saved {
                let again = certify(&mut keys, Some(&saved.emergency));
                assert_eq!(again.is_ok(), is, "{at}: {again:?}");
                assert!(again.is_ok() || again == Err(NO_EMERGENCY), "{at}");
            }
            assert_eq!(is_whole(&world, saved.as_ref(), &at), is, "{at}");
            whole += u32::from(is);
            not += u32::from(!is);
            op += 1;
        }
        // `make`, `seal`, `recovery`, and the realm's write with its draws.
        assert!(op > 8, "only {op} operations");
    }
    println!("{whole} crashes after the write, {not} before it");
    assert!(whole >= 4 && not > 20);
}

// ---- Storage and resumes in `certify_node` ----------------------------------------

/// The storage server never answers the write, and has made it or not. The
/// client asks again, and gets both in the end.
#[test]
fn a_write_that_nobody_answers_for() {
    for made in [false, true] {
        let (world, mut keys, saved) = left(50);
        let mut armed = true;
        world.sim().trouble = Some(Box::new(move |op| {
            (op == Op::Replace && std::mem::take(&mut armed)).then_some(Trouble::Never { made })
        }));
        let got = certify(&mut keys, Some(&saved.emergency));
        assert_eq!(got, Err(ManageError::Unfinished), "{made}");
        assert_eq!(slot(&world).realm.is_some(), made);
        assert_eq!(stored(&world).is_some(), made);
        world.sim().trouble = None;
        world.sim().now += 700 * SECOND;
        let ops = world.see().ops;
        certify(&mut keys, Some(&saved.emergency)).unwrap();
        assert_eq!(writes(&world, ops), usize::from(!made));
        assert!(opens(&saved, &slot(&world)), "{made}");
    }
    // One that takes no changes leaves no trace.
    let (world, mut keys, saved) = left(51);
    world.sim().trouble = Some(Box::new(|_| Some(Trouble::Offline)));
    let got = certify(&mut keys, Some(&saved.emergency));
    assert_eq!(got, Err(ManageError::StorageOffline));
    assert_eq!((slot(&world).realm, stored(&world)), (None, None));
}

/// The machine is resumed at each step of `certify_node`, or turns out to be
/// a copy. No certificate leaves, and the slot has both or neither.
#[test]
fn a_new_machine_in_certify_node() {
    let (world, mut keys, saved) = left(52);
    let before = world.see().ops;
    certify(&mut keys, Some(&saved.emergency)).unwrap();
    let steps = world.see().ops - before;
    assert!(steps > 4);
    for copy in [false, true] {
        for step in 1..=steps {
            let (world, mut keys, saved) = left(52);
            let at = world.see().ops + step;
            let change = if copy {
                Sim::become_a_copy
            } else {
                Sim::resume
            };
            world.sim().scripts.insert(at, Box::new(change));
            let got = certify(&mut keys, Some(&saved.emergency));
            let at = format!("step {step} of {steps}, a copy: {copy}");
            assert!(got.is_err(), "{at}");
            is_whole(&world, Some(&saved), &at);
            if copy {
                assert_eq!(keys.phase(), Phase::Stopping, "{at}");
                assert_eq!(keys.status().emergency, None, "{at}");
                continue;
            }
            world.sim().now += 2 * SECOND;
            certify(&mut keys, Some(&saved.emergency)).unwrap();
            assert!(is_whole(&world, Some(&saved), &at));
        }
    }
}
